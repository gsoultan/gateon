// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Starting the gateway.

use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use beerus::{App, Code, Ctx, Error, Job, Logger, Result, Server, grpcx};
use kinetio::net::{TcpListener, TcpStream};
use kinetio::time::timeout;
use kinetio_http::Config;

use crate::config::{Env, Management, why};
use crate::listening::{Limit, Listening, Sweeper, spots};
use crate::transport::{self, Traffic};
use crate::usecase::{
    Control, CopyLink, Door, Followed, Health, HubInlet, HubOutlet, Outlet, Post, Sockets, SpanWay, Spot, Talking, Told, restore,
};

/// A body that no operation streams is read by the gate, under a limit of its
/// own; what arrives here has none.
const LEAST_BODY: usize = 16 * 1024;

/// Runs the gateway until it is told to stop.
///
/// # Errors
/// When the environment or the configuration cannot be used, or the
/// management address is taken.
pub fn run() -> Result<()> {
    let env = Env::read()?;
    let workers = env.workers;
    for database in restore(&env)? {
        let about: [(&str, &dyn std::fmt::Display); 1] = [("database", &database)];
        Logger::default().warn("the copy from before the upgrade is back; what was written since is next to it", &about);
    }
    let control = Control::open(env)?;
    let log = control.logger();
    let management = Management::of(control.env(), control.config().management.as_ref())?;
    transport::register();
    if management.is_open_to_all() {
        log.warn(
            "anybody who can reach this host can reach the management API: set management.allowed_ips",
            &[("addr", &management.addr)],
        );
    }
    if let Some(why) = control.why_degraded() {
        log.error("nobody can sign in until the database answers", &[("err", &why)]);
    }
    if let Some(token) = control.setup_token() {
        log.info("open the dashboard to set this gateway up; it asks for the setup token", &[("setup_token", &token)]);
    }
    tell_unread(&control, &log);
    if let Some(to) = &control.env().copies.to {
        log.info("the audit trail is copied to another host", &[("to", &to.host), ("port", &to.port)]);
    }
    if let Some((events, _)) = control.sent_events() {
        let about: [(&str, &dyn std::fmt::Display); 2] = [("to", &events.shown()), ("format", &events.format.name())];
        log.info("security events are sent to a collector", &about);
    }
    // Before anything is listened at: the port of the dashboard may be one that
    // nobody is to find.
    tell(&log, control.tend_kernel());
    let (sockets, doors) = places(&control, management.addr, &log)?;
    log.info("the management API is listening", &[("addr", &management.addr)]);
    let served = beerus::serve(workers, |core| {
        let log = control.logger();
        let app = App::new("gateon").logger(log.clone());
        let app = if core == 0 { tended(app, &control, &log) } else { app };
        match listeners(&control, &management, (&doors, &sockets), &log) {
            Ok((server, sweeper, doors)) => doors.into_iter().fold(app.server(server).server(sweeper), App::server),
            Err(e) => app.server(Failed(e)),
        }
    });
    finish(&control, &log);
    served
}

/// The entrypoints with their limits.
type Doors = Vec<(Door, Limit)>;

/// Where the gateway listens, and what of it stayed open since the one before.
fn places(control: &Control, management: SocketAddr, log: &Logger) -> Result<(Arc<Sockets>, Doors)> {
    let (doors, cores) = (control.doors(), control.env().workers);
    let here = Spot::tcp(management);
    let wanted: Vec<(Spot, usize)> = doors.iter().flat_map(|door| spots(door, cores)).chain([(here, cores)]).collect();
    let sockets = Arc::new(Sockets::take(control, log, &wanted));
    // One that stayed open is this gateway's own.
    if !sockets.has(here) {
        is_free(management)?;
    }
    let limited = |door| {
        let (door, limit) = limited(control, door);
        (door, limit.keeping(&sockets))
    };
    let doors = doors.into_iter().map(limited).collect();
    Ok((sockets, doors))
}

/// Gives the core all that has to be done now and then.
fn tended(app: App, control: &Arc<Control>, log: &Logger) -> App {
    let all = [
        tend, renew, reach, locate, guard, list, ask, shift, bar, filter, count, keep, find, consult, trace, file, copy, report,
        inform, obey, replace, watch, follow, alert, export, share, talk, learn,
    ];
    all.into_iter().fold(app, |app, job| app.server(job(control, log.clone()))).server(look(control, log))
}

/// Tried once before the cores start, for one clear message instead of one
/// from each. They let others share the address, and another gateway could be
/// one of them: here nobody may.
fn is_free(addr: SocketAddr) -> Result<()> {
    let why = "set GATEON_MANAGEMENT_PORT or management.port to a free port";
    let told = |e| Error::internal_msg(format!("the management listener cannot use {addr}: {e} ({why})"));
    // One of the system's own, for it is closed at once.
    std::net::TcpListener::bind(addr).map(drop).map_err(told)
}

/// Writes down what was found in the last second, and waits still.
fn finish(control: &Control, log: &Logger) {
    // Another gateway takes them while this one still writes.
    control.leave_shared_addresses();
    if let Err(e) = control.tend_traces() {
        log.warn("the last traces could not be written down", &[("err", &e)]);
    }
    if let Err(e) = record(control).and_then(|()| if control.is_new() { Ok(()) } else { control.tend_throng(true) }) {
        log.warn("what was found last could not be written down", &[("err", &e)]);
    }
    control.release_kernel();
    control.send_last_copies();
    control.send_last_events();
    control.send_last_alerts();
    control.send_last_spans();
    control.send_last_to_hub();
}

/// Writes down what was found out about requests, and what firewalls decided.
fn record(control: &Control) -> Result<()> {
    if control.is_new() {
        return Ok(());
    }
    control.tend_ledgers();
    control.tend_unusual(Instant::now());
    control.tend_threats()?;
    control.tend_throng(false)
}

/// Says which variables are set and do nothing: a limit that somebody
/// believes in and that is not there is worse than none.
fn tell_unread(control: &Control, log: &Logger) {
    let (retired, unknown): (Vec<_>, Vec<_>) = control.unread_variables().into_iter().partition(|name| why(name).is_some());
    for (name, why) in retired.into_iter().filter_map(|name| Some((name, why(name)?))) {
        log.warn("this variable does nothing any more", &[("name", &name), ("why", &why)]);
    }
    if !unknown.is_empty() {
        log.warn("these variables are set and this gateway does not read them", &[("names", &unknown.join(", "))]);
    }
}

/// How often what is kept for a time is looked through.
const ROUND: Duration = Duration::from_secs(60 * 60);

/// Lets go of what has been kept long enough, for all the cores. It is no
/// thread of its own: one started before the cores would take the signals
/// that stop the gateway, and die of them with the requests in flight.
fn tend(control: &Arc<Control>, log: Logger) -> Job {
    let (control, told) = (control.clone(), log.clone());
    let work = async move |_: Ctx| {
        if control.is_setup_required() {
            return Ok(());
        }
        let gone = control.run(Control::tend_trail).await?;
        if gone > 0 {
            told.info("entries of the audit trail were let go", &[("entries", &gone)]);
        }
        Ok(())
    };
    Job::new("audit-retention", ROUND, work).logger(log)
}

/// How often it is seen to that the certificates between the gateway and its
/// services are good, and are the ones every gateway on the database has.
const RENEWAL: Duration = Duration::from_secs(60);

/// Renews those certificates and the list of the revoked.
fn renew(control: &Arc<Control>, log: Logger) -> Job {
    let control = control.clone();
    let work = async move |_: Ctx| {
        if control.is_setup_required() {
            return Ok(());
        }
        control.run(Control::tend_trust).await?;
        control.run(Control::tend_hosts).await?;
        control.renew_managed().await
    };
    Job::new("service-trust", RENEWAL, work).logger(log)
}

/// How often it is tried whether the Internet can be reached, and how soon
/// after the start.
const REACH: (Duration, Duration) = (Duration::from_secs(60), Duration::from_secs(5));
/// A server that is always there, and what it has to open within.
const AFAR: (&str, Duration) = ("1.1.1.1:443", Duration::from_secs(2));

/// Tries whether the Internet can be reached, for the page that says so. A
/// connection is opened and closed, and nothing is sent.
fn reach(control: &Arc<Control>, log: Logger) -> Job {
    let (control, last) = (control.clone(), Cell::new(None::<Instant>));
    let (every, soon) = REACH;
    let work = async move |_: Ctx| {
        if last.get().is_some_and(|at| at.elapsed() < every) {
            return Ok(());
        }
        let begun = Instant::now();
        last.set(Some(begun));
        let (place, patience) = AFAR;
        control.keep_reached(match timeout(patience, TcpStream::connect(place)).await {
            Ok(Ok(_)) => Ok(begun.elapsed()),
            Ok(Err(e)) => Err(format!("{place}: {e}")),
            Err(_) => Err(format!("{place} did not answer within {} seconds", patience.as_secs())),
        });
        Ok(())
    };
    Job::new("reach", soon, work).logger(log)
}

/// How often it is looked whether there is something to fetch.
const FETCH: Duration = Duration::from_secs(30);

/// Fetches what others publish: newer GeoIP databases and word of newer
/// releases when they are due, and the address this host has on the Internet while somebody looks at it.
fn locate(control: &Arc<Control>, log: Logger) -> Job {
    let (control, told) = (control.clone(), log.clone());
    let work = async move |_: Ctx| {
        control.look_from_outside().await;
        if let Some(kept) = control.renew_geoip().await? {
            told.info("newer GeoIP databases are in use", &[("files", &kept.join(", "))]);
        }
        for why in control.renew_crawlers().await {
            told.warn("a list of a crawler's addresses could not be had; the last one is used", &[("why", &why)]);
        }
        if let Some(newer) = control.check_when_due().await {
            told.info("there is a newer release of Gateon", &[("latest", &newer)]);
        }
        Ok(())
    };
    Job::new("fetch", FETCH, work).logger(log)
}

/// How soon a feed that somebody has added is fetched.
const LISTED: Duration = Duration::from_secs(2);

/// Fetches the lists of malicious addresses. One that takes long keeps nobody
/// else waiting.
fn list(control: &Arc<Control>, log: Logger) -> Job {
    let (control, told) = (control.clone(), log.clone());
    let work = async move |_: Ctx| {
        let Some((entries, left)) = control.renew_feeds().await else { return Ok(()) };
        told.info("the IP reputation feeds are in force", &[("entries", &entries)]);
        left.iter().for_each(|why| told.warn("not all of an IP reputation feed is in force", &[("why", why)]));
        Ok(())
    };
    Job::new("ip-feeds", LISTED, work).logger(log)
}

/// How often others are asked about a client at the most.
const ASKED: Duration = Duration::from_secs(1);

/// Asks the IP reputation providers about clients that attacked.
fn ask(control: &Arc<Control>, log: Logger) -> Job {
    let control = control.clone();
    let work = async move |_: Ctx| {
        control.ask_around().await;
        Ok(())
    };
    Job::new("ip-opinions", ASKED, work).logger(log)
}

/// How soon what somebody asks of `ClamAV` is begun.
const SOON: Duration = Duration::from_secs(2);

/// Does to `ClamAV` what is to be done.
fn guard(control: &Arc<Control>, log: Logger) -> Job {
    let (control, told) = (control.clone(), log.clone());
    let work = async move |_: Ctx| {
        tell(&told, control.tend_clamav().await);
        Ok(())
    };
    Job::new("clamav", SOON, work).logger(log)
}

/// How soon a block set at another gateway on the database is in force here.
const BARRED: Duration = Duration::from_secs(5);

/// Learns of the blocks that others set and lift.
fn bar(control: &Arc<Control>, log: Logger) -> Job {
    let control = control.clone();
    let work = async move |_: Ctx| {
        if control.is_setup_required() {
            return Ok(());
        }
        match control.run(Control::tend_blocks).await {
            // That the database is down has been said, and is not said again
            // every few seconds.
            Err(e) if e.code == Code::UNAVAILABLE => Ok(()),
            done => done,
        }
    };
    Job::new("blocks", BARRED, work).logger(log)
}

fn tell(log: &Logger, all: Vec<Told>) {
    for one in all {
        if one.is_bad { log.warn(&one.what, &[]) } else { log.info(&one.what, &[]) }
    }
}

/// Has the kernel drop what blocked addresses send.
fn filter(control: &Arc<Control>, log: Logger) -> Job {
    let (control, told) = (control.clone(), log.clone());
    let work = async move |_: Ctx| {
        tell(&told, control.run(|c| Ok(c.tend_kernel())).await?);
        Ok(())
    };
    Job::new("kernel-filter", BARRED, work).logger(log)
}

/// How soon what was found out about requests is written down.
const KEPT: Duration = Duration::from_secs(1);

/// Writes down what was found out about requests.
fn keep(control: &Arc<Control>, log: Logger) -> Job {
    let control = control.clone();
    let work = async move |_: Ctx| {
        match control.run(record).await {
            // It waits until the database is back, which the log tells.
            Err(e) if e.code == Code::UNAVAILABLE => Ok(()),
            done => done,
        }
    };
    Job::new("findings", KEPT, work).logger(log)
}

/// How often it is said how many lines were left out of the log.
const COUNTED: Duration = Duration::from_secs(30);

/// Says how many lines that requests caused were not written.
fn count(control: &Arc<Control>, log: Logger) -> Job {
    let control = control.clone();
    let work = async move |_: Ctx| {
        control.tell_left_out_lines();
        Ok(())
    };
    Job::new("left-out-lines", COUNTED, work).logger(log)
}

/// Takes the steps of canary releases that are due.
fn shift(control: &Arc<Control>, log: Logger) -> Job {
    let (control, told) = (control.clone(), log.clone());
    let work = async move |_: Ctx| {
        for (what, is_bad) in control.run(|c| Ok(c.tend_canaries(Instant::now()))).await? {
            if is_bad { told.warn(&what, &[]) } else { told.info(&what, &[]) }
        }
        Ok(())
    };
    Job::new("canary", Duration::from_secs(1), work).logger(log)
}

/// How long the advisory worker waits for more to be asked about.
const GATHERED: Duration = Duration::from_secs(2);

/// Asks the advisory worker about requests that were let through.
fn consult(control: &Arc<Control>, log: Logger) -> Job {
    let control = control.clone();
    let work = async move |_: Ctx| {
        control.ask_worker().await;
        Ok(())
    };
    Job::new("advisory", GATHERED, work).logger(log)
}

/// Writes down the traces of requests.
fn trace(control: &Arc<Control>, log: Logger) -> Job {
    let control = control.clone();
    let work = async move |_: Ctx| control.run(Control::tend_traces).await;
    Job::new("traces", KEPT, work).logger(log)
}

/// How soon an entry of the audit trail is on its way to the other host.
const COPIED: Duration = Duration::from_millis(200);

/// Sends the audit trail to the other host.
fn copy(control: &Arc<Control>, log: Logger) -> Job {
    let (control, link) = (control.clone(), Cell::new(CopyLink::default()));
    let work = async move |_: Ctx| {
        let mut held = link.take();
        control.send_copies(&mut held).await;
        link.set(held);
        Ok(())
    };
    Job::new("audit-copy", COPIED, work).logger(log)
}

/// Sends alerts to who wants to know at once.
fn alert(control: &Arc<Control>, log: Logger) -> Job {
    let (control, post) = (control.clone(), Cell::new(Post::default()));
    let work = async move |_: Ctx| {
        let mut held = post.take();
        control.send_alerts(&mut held).await;
        post.set(held);
        Ok(())
    };
    Job::new("alerts", COPIED, work).logger(log)
}

/// How often it is seen to who holds the addresses that gateways share.
const SHARED: Duration = Duration::from_millis(200);

/// Takes part in the election of who holds them. What it asks of the kernel
/// is answered at once.
fn share(control: &Arc<Control>, log: Logger) -> Job {
    let control = control.clone();
    let work = async move |_: Ctx| {
        control.tend_shared_addresses();
        Ok(())
    };
    Job::new("shared-addresses", SHARED, work).logger(log)
}

/// How soon a change made at another gateway on the database is in force here.
const LEARNED: Duration = Duration::from_secs(2);

/// Learns of what is configured at other gateways.
fn learn(control: &Arc<Control>, log: Logger) -> Job {
    let control = control.clone();
    let work = async move |_: Ctx| {
        if control.is_setup_required() {
            return Ok(());
        }
        match control.run(Control::tend_objects).await {
            // As with the blocks.
            Err(e) if e.code == Code::UNAVAILABLE => Ok(()),
            done => done,
        }
    };
    Job::new("configuration", LEARNED, work).logger(log)
}

/// Tells other gateways of clients, and hears of theirs.
fn talk(control: &Arc<Control>, log: Logger) -> Job {
    let (control, talking) = (control.clone(), Cell::new(Talking::default()));
    let work = async move |_: Ctx| {
        let mut held = talking.take();
        control.gossip(&mut held).await;
        talking.set(held);
        Ok(())
    };
    Job::new("gossip", SHARED, work).logger(log)
}

/// Sends traces to a collector of them.
fn export(control: &Arc<Control>, log: Logger) -> Job {
    let (control, way) = (control.clone(), Cell::new(SpanWay::default()));
    let work = async move |_: Ctx| {
        let mut held = way.take();
        control.send_spans(&mut held).await;
        way.set(held);
        Ok(())
    };
    Job::new("trace-export", KEPT, work).logger(log)
}

/// Sends security events to their collector.
fn report(control: &Arc<Control>, log: Logger) -> Job {
    let (control, outlet) = (control.clone(), Cell::new(Outlet::default()));
    let work = async move |_: Ctx| {
        let mut held = outlet.take();
        control.send_events(&mut held).await;
        outlet.set(held);
        Ok(())
    };
    Job::new("security-events", COPIED, work).logger(log)
}

/// Tells a Wardeon hub of security events.
fn inform(control: &Arc<Control>, log: Logger) -> Job {
    let (control, outlet) = (control.clone(), Cell::new(HubOutlet::default()));
    let work = async move |_: Ctx| {
        let mut held = outlet.take();
        control.send_to_hub(&mut held).await;
        outlet.set(held);
        Ok(())
    };
    Job::new("wardeon-events", COPIED, work).logger(log)
}

/// Blocks the addresses that a Wardeon hub asks for.
fn obey(control: &Arc<Control>, log: Logger) -> Job {
    let (control, inlet) = (control.clone(), Cell::new(HubInlet::default()));
    let work = async move |ctx: Ctx| {
        let mut held = inlet.take();
        control.take_from_hub(&mut held, &ctx).await;
        inlet.set(held);
        Ok(())
    };
    Job::new("wardeon-blocks", ASKED, work).logger(log)
}

/// How soon the program that installed this release hears that it is there,
/// and how soon one that somebody asks for is fetched.
const HEARD: Duration = Duration::from_millis(500);

/// Does what the gateway has to do for an upgrade.
fn replace(control: &Arc<Control>, log: Logger) -> Job {
    let (control, told) = (control.clone(), log.clone());
    let work = async move |_: Ctx| {
        if control.tell_arrival()? {
            told.info("the upgrade knows that this release is there", &[("release", &control.env().updates.running)]);
        }
        control.tend_installs().await;
        Ok(())
    };
    Job::new("upgrade", HEARD, work).logger(log)
}

/// How often the files of traces are seen to.
const FILED: Duration = Duration::from_secs(60);

/// Archives traces, and lets go of old ones.
fn file(control: &Arc<Control>, log: Logger) -> Job {
    let control = control.clone();
    let work = async move |_: Ctx| control.run(Control::tend_trace_files).await;
    Job::new("trace-files", FILED, work).logger(log)
}

/// Looks whether files have changed that should not.
fn watch(control: &Arc<Control>, log: Logger) -> Job {
    let (control, every) = (control.clone(), control.env().threats.looks);
    let work = async move |ctx: Ctx| {
        let looked = ctx.run(control.run(Control::look_at_files)).await;
        looked.unwrap_or_else(|_| {
            // It would be waited for.
            control.leave_files();
            Ok(())
        })
    };
    Job::new("watched-files", every, work).logger(log)
}

/// Does what the Ingresses and HTTPRoutes of the Kubernetes cluster ask for.
fn follow(control: &Arc<Control>, log: Logger) -> Job {
    let (control, followed) = (control.clone(), Cell::new(Followed::default()));
    let work = async move |ctx: Ctx| {
        let mut held = followed.take();
        // The cluster takes some seconds to say that nothing has changed.
        if ctx.run(control.follow_cluster(&mut held)).await.is_ok() {
            followed.set(held);
        }
        Ok(())
    };
    Job::new("kubernetes", ASKED, work).logger(log)
}

/// Looks up the backends of services that do not list them.
fn find(control: &Arc<Control>, log: Logger) -> Job {
    let control = control.clone();
    let work = async move |_: Ctx| {
        control.tend_discovery();
        Ok(())
    };
    Job::new("discovery", Duration::from_secs(1), work).logger(log)
}

/// Tries the backends that are due.
fn look(control: &Arc<Control>, log: &Logger) -> Job {
    let (control, health) = (control.clone(), Health::new(transport::limits(control), log.clone()));
    let work = async move |_: Ctx| {
        health.tend(&control.plan());
        Ok(())
    };
    Job::new("health", Duration::from_secs(1), work).logger(log.clone())
}

/// An entrypoint with the limits that all cores hold to together.
fn limited(control: &Control, door: Door) -> (Door, Limit) {
    let (most, each) = match control.tier().as_str() {
        "minimal" => (1000, 128),
        "enterprise" => (50_000, 1024),
        _ => (10_000, 256),
    };
    let limit = Limit::new(door.most.unwrap_or(most), control.env().traffic.most_of_one.unwrap_or(each));
    (door, limit)
}

/// One core's listeners: the management API's, and the entrypoints'.
fn listeners(
    control: &Arc<Control>,
    management: &Management,
    (doors, sockets): (&Doors, &Sockets),
    log: &Logger,
) -> Result<(impl Server + use<>, Sweeper, Vec<impl Server + use<>>)> {
    let management_here = Rc::new(management.clone());
    let gate = Rc::new(transport::service(control, &management_here, log)?);
    let mut config = Config::default();
    config.max_body_size = LEAST_BODY;
    if let Some(head) = control.env().traffic.heads.0 {
        config.max_head_size = head;
    }
    let traffic = Rc::new(Traffic::new(control.clone()));
    let doors = doors.iter().map(|(door, limit)| Listening::at(door.clone(), limit.clone(), &traffic, &gate, log)).collect();
    let listener = match sockets.tcp(management.addr) {
        Some(kept) => kept,
        None => sockets.open(log, Spot::tcp(management.addr), TcpListener::bind_reuseport)?,
    };
    Ok((grpcx::Server::on(listener, gate).config(config), Sweeper(traffic), doors))
}

/// Stops every core with the error one of them met while starting.
struct Failed(Error);

impl Server for Failed {
    fn serve(&self, _: Ctx) -> beerus::BoxFuture<'_, Result<()>> {
        Box::pin(async { Err(self.0.clone()) })
    }

    fn shutdown(&self, _: Ctx) -> beerus::BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_gateway_gets_no_part_of_the_first_ones_management_api() -> Result<()> {
        kinetio::block_on(async {
            let first = TcpListener::bind_reuseport("127.0.0.1:0")?;
            let addr = first.local_addr()?;
            assert!(is_free(addr).is_err());
            drop(first);
            while is_free(addr).is_err() {
                kinetio::time::sleep(Duration::from_millis(1)).await;
            }
            Ok(())
        })
    }
}
