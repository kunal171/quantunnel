//! Asking a running tunnel about itself, or changing it, from outside its
//! task.
//!
//! All tunnel state is owned by the one task that runs the event loop, so
//! nothing else can touch it directly. A [`QueryHandle`] sends that task a
//! closure, the loop runs it against the tunnel between two of its other
//! steps, and the closure's result comes back on a channel.
//! [`QueryHandle::ask`] reads; the status socket works this way.
//! [`QueryHandle::change`] also modifies, which is how peers are added to
//! and removed from a running server. Neither needs a lock.

use std::future::pending;

use tokio::sync::{mpsc, oneshot};

/// One question for the event loop: a closure it runs against the tunnel.
type Query<T> = Box<dyn FnOnce(&mut T) + Send>;

/// The receiving end: the event loop takes one query at a time from it.
///
/// Created together with its [`QueryHandle`] by [`channel`]. A loop that
/// nobody can question takes [`Queries::none`].
pub struct Queries<T> {
    receiver: Option<mpsc::Receiver<Query<T>>>,
}

impl<T> Queries<T> {
    /// Queries that never arrive, for an event loop with no questioners.
    pub const fn none() -> Self {
        Self { receiver: None }
    }

    /// Waits for the next query. Once every handle has been dropped, or when
    /// there never was one, this waits forever, so the event loop can keep
    /// it in its `select!` unconditionally.
    pub(crate) async fn next(&mut self) -> Query<T> {
        if let Some(receiver) = &mut self.receiver {
            if let Some(query) = receiver.recv().await {
                return query;
            }

            // Closed: stop polling a channel that can only say so again.
            self.receiver = None;
        }

        pending().await
    }
}

/// The asking end, usable from any task and cheap to clone.
pub struct QueryHandle<T> {
    sender: mpsc::Sender<Query<T>>,
}

impl<T> Clone for QueryHandle<T> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
        }
    }
}

impl<T: 'static> QueryHandle<T> {
    /// Runs `question` against the tunnel inside its event loop and returns
    /// the answer.
    ///
    /// `None` means the event loop has ended, so there is nothing left to
    /// ask. The closure must not block: it runs on the tunnel's own task,
    /// between handling two datagrams.
    pub async fn ask<R>(&self, question: impl FnOnce(&T) -> R + Send + 'static) -> Option<R>
    where
        R: Send + 'static,
    {
        self.change(move |tunnel| question(tunnel)).await
    }

    /// Runs `change` with exclusive access to the tunnel inside its event
    /// loop and returns what it returns.
    ///
    /// This is how a running tunnel is modified from another task, for
    /// example with `ServerTunnel::add_peer` and `ServerTunnel::remove_peer`.
    /// After the closure the loop continues with whatever the tunnel now
    /// needs, including a changed deadline. `None` means the event loop has
    /// ended. The closure must not block.
    pub async fn change<R>(&self, change: impl FnOnce(&mut T) -> R + Send + 'static) -> Option<R>
    where
        R: Send + 'static,
    {
        let (reply, answer) = oneshot::channel();
        let query: Query<T> = Box::new(move |tunnel| {
            // The asker may have given up waiting; that is its business.
            let _ = reply.send(change(tunnel));
        });

        self.sender.send(query).await.ok()?;
        answer.await.ok()
    }
}

/// Creates a connected handle and receiver.
///
/// `capacity` bounds how many questions can wait for the event loop; a
/// handle whose question does not fit waits until one is taken.
pub fn channel<T>(capacity: usize) -> (QueryHandle<T>, Queries<T>) {
    let (sender, receiver) = mpsc::channel(capacity);

    (
        QueryHandle { sender },
        Queries {
            receiver: Some(receiver),
        },
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Queries, channel};

    #[tokio::test]
    async fn a_question_runs_against_the_value_and_its_answer_comes_back() {
        let (handle, mut queries) = channel::<Vec<u32>>(4);
        let mut state = vec![1, 2, 3];

        let asking = tokio::spawn(async move { handle.ask(|numbers| numbers.len()).await });
        let query = queries.next().await;

        query(&mut state);

        assert_eq!(asking.await.unwrap(), Some(3));
    }

    #[tokio::test]
    async fn a_change_modifies_the_value_and_returns_its_result() {
        let (handle, mut queries) = channel::<Vec<u32>>(4);
        let mut state = vec![1, 2, 3];

        let changing = tokio::spawn(async move {
            handle
                .change(|numbers| {
                    numbers.push(4);
                    numbers.len()
                })
                .await
        });
        let query = queries.next().await;

        query(&mut state);

        assert_eq!(changing.await.unwrap(), Some(4));
        assert_eq!(state, [1, 2, 3, 4]);
    }

    #[tokio::test]
    async fn an_ended_event_loop_answers_none() {
        let (handle, queries) = channel::<u8>(1);

        drop(queries);

        assert_eq!(handle.ask(|byte| *byte).await, None);
    }

    #[tokio::test]
    async fn a_dropped_question_is_harmless() {
        let (handle, mut queries) = channel::<u8>(1);
        let asking = tokio::spawn(async move { handle.ask(|byte| *byte).await });
        let query = queries.next().await;

        asking.abort();
        // Nobody is waiting for this answer any more; running it must not panic.
        query(&mut 7);
    }

    #[tokio::test]
    async fn no_handles_means_waiting_forever() {
        let (handle, mut queries) = channel::<u8>(1);

        drop(handle);

        let waited = tokio::time::timeout(Duration::from_millis(20), queries.next()).await;

        assert!(waited.is_err(), "a closed channel should wait, not return");

        let mut none = Queries::<u8>::none();
        let waited = tokio::time::timeout(Duration::from_millis(20), none.next()).await;

        assert!(waited.is_err());
    }
}
