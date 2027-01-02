// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Whose an address is.

use std::sync::{Arc, Mutex, PoisonError};

use beerus::Result;

/// Whether an address is this gateway's. Every core has a listener of its own
/// there, which the system allows by letting sockets share it. It lets
/// another process share it just the same, and that one would get a part of
/// the traffic with nothing to tell of it: a second gateway started by
/// mistake, say. So the first core looks whether anybody is there.
#[derive(Clone, Debug, Default)]
pub struct Claim(Arc<Mutex<bool>>);

impl Claim {
    /// What was `kept` there, which makes it ours, or what `open` opens where
    /// others of this process may. `alone` opens the same where nobody else
    /// may be, and has to let go of it at once.
    ///
    /// # Errors
    /// Those of `alone` and `open`.
    pub fn open<T, A>(
        &self,
        kept: impl FnOnce() -> Option<T>,
        alone: impl FnOnce() -> Result<A>,
        open: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let mut is_ours = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(kept) = kept() {
            *is_ours = true;
            return Ok(kept);
        }
        if !*is_ours {
            drop(alone()?);
        }
        let opened = open()?;
        *is_ours = true;
        Ok(opened)
    }
}

#[cfg(test)]
mod tests {
    use beerus::Error;
    use kinetio::net::{TcpListener, UdpSocket};

    use super::*;

    /// What `take` gets once whoever was there has gone.
    async fn until<T>(take: impl Fn() -> Result<T>) -> T {
        loop {
            match take() {
                Ok(taken) => return taken,
                Err(_) => kinetio::time::sleep(std::time::Duration::from_millis(1)).await,
            }
        }
    }

    #[test]
    fn an_address_is_shared_among_the_cores_and_with_nobody_else() -> Result<()> {
        kinetio::block_on(async {
            let other = TcpListener::bind_reuseport("127.0.0.1:0")?;
            let addr = other.local_addr()?;
            let (ours, theirs) = (Claim::default(), Claim::default());
            let take = |claim: &Claim| {
                let alone = || std::net::TcpListener::bind(addr).map_err(Error::from);
                claim.open(|| None, alone, || TcpListener::bind_reuseport(addr).map_err(Error::from))
            };
            assert!(take(&ours).is_err(), "somebody else is there");
            drop(other);
            let _first = until(|| take(&ours)).await;
            let _second = take(&ours.clone())?;
            assert!(take(&theirs).is_err());
            Ok(())
        })
    }

    #[test]
    fn one_for_datagrams_is_no_different() -> Result<()> {
        kinetio::block_on(async {
            let claim = Claim::default();
            let other = UdpSocket::bind_reuseport("127.0.0.1:0")?;
            let addr = other.local_addr()?;
            let take = || {
                let alone = || std::net::UdpSocket::bind(addr).map_err(Error::from);
                claim.open(|| None, alone, || UdpSocket::bind_reuseport(addr).map_err(Error::from))
            };
            assert!(take().is_err());
            drop(other);
            let _both = (until(take).await, take()?);
            Ok(())
        })
    }
}
