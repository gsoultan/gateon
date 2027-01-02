// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! So many at once, and the others in a line until it is their turn.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

/// Places, and who waits for one. All cores share it, and while nobody waits
/// no lock is taken.
#[derive(Debug, Default)]
pub struct Queue {
    taken: AtomicU32,
    /// How many wait, for who leaves to see without the lock.
    waiting: AtomicUsize,
    line: Mutex<VecDeque<Arc<Waiter>>>,
}

/// A place, until this is dropped.
#[derive(Debug)]
pub struct Place<'a> {
    of: &'a Queue,
    most: u32,
}

/// One who waits.
#[derive(Debug)]
struct Waiter(Mutex<Turn>);

#[derive(Debug)]
struct Turn {
    /// A place is theirs, and they have not come for it yet.
    has_place: bool,
    waker: Waker,
}

/// Waits for a place.
#[derive(Debug)]
pub struct Entering<'a> {
    of: &'a Queue,
    most: u32,
    waiter: Option<Arc<Waiter>>,
}

fn lock<T>(of: &Mutex<T>) -> MutexGuard<'_, T> {
    of.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Queue {
    /// Waits until fewer than `most` are in, first come first served.
    /// Whoever gives up just drops this.
    pub fn enter(&self, most: u32) -> Entering<'_> {
        Entering { of: self, most, waiter: None }
    }

    /// A place, if there is one right now. Nobody goes before those who wait.
    pub fn enter_now(&self, most: u32) -> Option<Place<'_>> {
        (self.waiting.load(SeqCst) == 0 && self.take(most)).then(|| Place { of: self, most })
    }

    fn take(&self, most: u32) -> bool {
        let mut taken = self.taken.load(SeqCst);
        while taken < most {
            match self.taken.compare_exchange_weak(taken, taken + 1, SeqCst, SeqCst) {
                Ok(_) => return true,
                Err(now) => taken = now,
            }
        }
        false
    }

    /// Gives the places that are free to those who have waited longest.
    fn hand_on(&self, line: &mut VecDeque<Arc<Waiter>>, most: u32) {
        while !line.is_empty() && self.take(most) {
            let Some(first) = line.pop_front() else { return };
            self.waiting.store(line.len(), SeqCst);
            let mut turn = lock(&first.0);
            turn.has_place = true;
            turn.waker.wake_by_ref();
        }
    }

    fn leave(&self, most: u32) {
        self.taken.fetch_sub(1, SeqCst);
        // Whoever gets in line says so before they look for a place, so one
        // of the two sees the other.
        if self.waiting.load(SeqCst) > 0 {
            self.hand_on(&mut lock(&self.line), most);
        }
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.of.leave(self.most);
    }
}

impl<'a> Future for Entering<'a> {
    type Output = Place<'a>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Place<'a>> {
        let (of, most) = (self.of, self.most);
        if let Some(waiter) = &self.waiter {
            let mut turn = lock(&waiter.0);
            if !turn.has_place {
                turn.waker.clone_from(context.waker());
                return Poll::Pending;
            }
            drop(turn);
            self.waiter = None;
            return Poll::Ready(Place { of, most });
        }
        if let Some(place) = of.enter_now(most) {
            return Poll::Ready(place);
        }
        let waiter = Arc::new(Waiter(Mutex::new(Turn { has_place: false, waker: context.waker().clone() })));
        let mut line = lock(&of.line);
        line.push_back(waiter.clone());
        of.waiting.store(line.len(), SeqCst);
        // A place may have become free just now. Then the waker is called,
        // and this is asked again.
        of.hand_on(&mut line, most);
        self.waiter = Some(waiter);
        Poll::Pending
    }
}

impl Drop for Entering<'_> {
    fn drop(&mut self) {
        let Some(waiter) = self.waiter.take() else { return };
        let mut line = lock(&self.of.line);
        // Who waits no longer is most often who has waited longest.
        if let Some(at) = line.iter().position(|one| Arc::ptr_eq(one, &waiter)) {
            line.remove(at);
            self.of.waiting.store(line.len(), SeqCst);
        }
        drop(line);
        let has_place = lock(&waiter.0).has_place;
        if has_place {
            self.of.leave(self.most);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;
    use std::time::Duration;

    use kinetio::time::timeout;

    use super::*;

    /// What is known of one who waits, asked just once.
    fn ask<'a>(one: &mut Entering<'a>) -> Option<Place<'a>> {
        match Pin::new(one).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(place) => Some(place),
            Poll::Pending => None,
        }
    }

    #[test]
    fn who_came_first_is_served_first() {
        let queue = Queue::default();
        let (mut first, mut second, mut third, mut last) = (queue.enter(1), queue.enter(1), queue.enter(1), queue.enter(1));
        let inside = ask(&mut first);
        assert!(inside.is_some() && ask(&mut second).is_none() && ask(&mut third).is_none());
        drop(inside);
        assert!(ask(&mut last).is_none(), "the place is promised");
        assert!(ask(&mut third).is_none());
        let inside = ask(&mut second);
        assert!(inside.is_some());
        drop(inside);
        // Who gives up, before their turn or just when it came, keeps nobody
        // out.
        drop(third);
        let inside = ask(&mut last);
        assert!(inside.is_some());
        let mut later = queue.enter(1);
        assert!(ask(&mut later).is_none());
        drop(later);
        drop(inside);
        assert_eq!((queue.taken.load(SeqCst), queue.waiting.load(SeqCst)), (0, 0));
        assert!(ask(&mut queue.enter(1)).is_some());
    }

    #[test]
    fn on_all_cores_together_there_are_no_more_than_may_be() {
        let (queue, inside, highest) = (Queue::default(), AtomicU32::new(0), AtomicU32::new(0));
        let work = async || {
            for round in 0..2000 {
                // Some give up at once, which must lose no place.
                if round % 7 == 0 {
                    let _ = ask(&mut queue.enter(3));
                }
                let place = timeout(Duration::from_secs(20), queue.enter(3)).await;
                assert!(place.is_ok(), "a place was lost");
                highest.fetch_max(inside.fetch_add(1, SeqCst) + 1, SeqCst);
                kinetio::yield_now().await;
                inside.fetch_sub(1, SeqCst);
            }
        };
        std::thread::scope(|threads| {
            for _ in 0..4 {
                // One thread alone asks for more than there are, in case the
                // others get no time to run beside it.
                threads.spawn(|| {
                    kinetio::block_on(async {
                        let (two, more) = (kinetio::future::join(work(), work()), kinetio::future::join(work(), work()));
                        kinetio::future::join(two, more).await
                    })
                });
            }
        });
        assert_eq!((queue.taken.load(SeqCst), queue.waiting.load(SeqCst), highest.load(SeqCst)), (0, 0, 3));
    }
}
