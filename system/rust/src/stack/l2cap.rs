/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! Implementation of the l2cap::Channel trait over stack GAP APIs.

use crate::core::gap;
#[cfg(not(test))]
use crate::sys::stack_gap;
#[cfg(test)]
use crate::sys::stack_gap_mock as stack_gap;
use crate::types::{Address, Psm};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};

#[derive(Debug)]
pub struct Channel {
    handle: stack_gap::Handle,
    psm: Psm,
    event_rx: mpsc::UnboundedReceiver<stack_gap::Event>,
    /// True if the stack reports the channel as congested.
    /// When this happens all new write requests are blocked until the Uncongested
    /// event is received.
    congested: bool,
    /// True if write requests are submitted and pending.
    /// Cleared when the event TxEmpty is received.
    write_pending: bool,
    /// Channel state.
    state: State,
    /// Notify when the channel is closed, locally or remotely.
    closed: Arc<Notify>,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum State {
    Open,
    Closing,
    Closed,
}

impl Channel {
    pub(super) async fn new(
        address: Address,
        psm: Psm,
        mode: gap::ChannelMode,
        security: gap::LeSecurity,
    ) -> Result<(Self, mpsc::UnboundedSender<stack_gap::Event>), stack_gap::Error> {
        let handle = stack_gap::open(false, address, psm, mode, security).await?;
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        Ok((
            Self {
                handle,
                psm,
                event_rx,
                write_pending: false,
                congested: false,
                state: State::Open,
                closed: Arc::new(Notify::new()),
            },
            event_tx,
        ))
    }

    pub(super) fn handle(&self) -> stack_gap::Handle {
        self.handle
    }

    fn default_event_handler<T>(
        &mut self,
        evt: stack_gap::Event,
        cx: &mut Context<'_>,
    ) -> Poll<Result<T, std::io::Error>> {
        match evt {
            stack_gap::Event::Closed(_) => {
                self.state = State::Closed;
                self.closed.notify_waiters();
                Poll::Ready(Err(std::io::Error::other("Channel closed")))
            }
            stack_gap::Event::TxEmpty => {
                self.write_pending = false;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            stack_gap::Event::Uncongested => {
                self.congested = false;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            stack_gap::Event::Congested => {
                self.congested = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            _ => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }
}

impl gap::Channel for Channel {
    fn psm(&self) -> Psm {
        self.psm
    }

    fn closed(&self) -> impl Future<Output = ()> {
        let closed_notified = self.closed.notified();
        let is_closed = self.state == State::Closed;
        async move {
            if !is_closed {
                closed_notified.await
            }
        }
    }
}

impl AsyncRead for Channel {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        unimplemented!()
    }
}

impl AsyncWrite for Channel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.congested {
            // Block the write request while the channel is congested.
            match ready!(self.event_rx.poll_recv(cx)) {
                None => {
                    return Poll::Ready(Err(std::io::Error::other("Event stream dead")));
                }
                Some(stack_gap::Event::Uncongested) => {
                    self.congested = false;
                    // Fallthrough to the call to stack_gap::write outside the congested check.
                    // We cannot return Ok(0) here as that would be interpreted as EOF by
                    // AsyncWriteExt::write_all.
                }
                Some(evt) => {
                    return self.default_event_handler(evt, cx);
                }
            }
        }

        match stack_gap::write(self.handle, buf) {
            Ok(()) => {
                self.write_pending = true;
                Poll::Ready(Ok(buf.len()))
            }
            Err(e) => Poll::Ready(Err(std::io::Error::other(e))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.write_pending {
            // Wait for the TX empty event to be received when write requests are still pending.
            match ready!(self.event_rx.poll_recv(cx)) {
                None => {
                    return Poll::Ready(Err(std::io::Error::other("Event stream dead")));
                }
                Some(stack_gap::Event::TxEmpty) => {
                    self.write_pending = false;
                    return Poll::Ready(Ok(()));
                }
                Some(evt) => {
                    return self.default_event_handler(evt, cx);
                }
            }
        }

        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.state {
            State::Open => {
                let handle = self.handle;
                tokio::task::spawn_local(async move {
                    let _ = stack_gap::close(handle).await;
                });
                self.state = State::Closing;
                Poll::Pending
            }
            State::Closing => match ready!(self.event_rx.poll_recv(cx)) {
                None => Poll::Ready(Err(std::io::Error::other("Event stream dead"))),
                Some(stack_gap::Event::Closed(_)) => {
                    self.state = State::Closed;
                    self.closed.notify_waiters();
                    Poll::Ready(Ok(()))
                }
                Some(evt) => self.default_event_handler(evt, cx),
            },
            State::Closed => Poll::Ready(Ok(())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::gap::Channel as _;
    use crate::sys::stack_gap_mock;
    use tokio::io::AsyncWriteExt;

    async fn setup_test_channel() -> (Channel, mpsc::UnboundedSender<stack_gap::Event>) {
        stack_gap_mock::mock_setup();
        stack_gap_mock::queue_open_response(Ok(stack_gap::Handle(1)));
        let addr = Address::from_be_bytes([1, 2, 3, 4, 5, 6]);
        let psm = Psm::new(0x1001);
        let mode =
            gap::ChannelMode::CreditBasedFlowControl { mtu: 23, mps: 23, initial_credits: 10 };
        let security = gap::LeSecurity::Secrecy(gap::security::LeMode1Level::NoSecurity);

        let (channel, event_tx) =
            Channel::new(addr, psm, mode, security).await.expect("Channel::new failed");

        // Consume the Open call in mock
        stack_gap_mock::expect_call(stack_gap_mock::Call::Open {
            is_server: false,
            address: addr,
            psm,
            mode,
            security,
        })
        .await;

        (channel, event_tx)
    }

    #[tokio::test]
    async fn test_channel_open_success() {
        stack_gap_mock::mock_setup();
        stack_gap_mock::queue_open_response(Ok(stack_gap::Handle(1)));
        let addr = Address::from_be_bytes([1, 2, 3, 4, 5, 6]);
        let psm = Psm::new(0x1001);
        let mode =
            gap::ChannelMode::CreditBasedFlowControl { mtu: 23, mps: 23, initial_credits: 10 };
        let security = gap::LeSecurity::Secrecy(gap::security::LeMode1Level::NoSecurity);

        let res = Channel::new(addr, psm, mode, security).await;
        assert!(res.is_ok());
        let (channel, _event_tx) = res.unwrap();
        assert_eq!(channel.handle(), stack_gap::Handle(1));

        stack_gap_mock::expect_call(stack_gap_mock::Call::Open {
            is_server: false,
            address: addr,
            psm,
            mode,
            security,
        })
        .await;
    }

    #[tokio::test]
    async fn test_channel_open_failure() {
        stack_gap_mock::mock_setup();
        stack_gap_mock::queue_open_response(Err(stack_gap::Error::ConnFailed));
        let addr = Address::from_be_bytes([1, 2, 3, 4, 5, 6]);
        let psm = Psm::new(0x1001);
        let mode =
            gap::ChannelMode::CreditBasedFlowControl { mtu: 23, mps: 23, initial_credits: 10 };
        let security = gap::LeSecurity::Secrecy(gap::security::LeMode1Level::NoSecurity);

        let res = Channel::new(addr, psm, mode, security).await;
        assert!(res.is_err());
        assert!(matches!(res.err(), Some(stack_gap::Error::ConnFailed)));

        stack_gap_mock::expect_call(stack_gap_mock::Call::Open {
            is_server: false,
            address: addr,
            psm,
            mode,
            security,
        })
        .await;
    }

    #[tokio::test]
    async fn test_channel_write_success() {
        let (mut channel, _event_tx) = setup_test_channel().await;

        let data = vec![1, 2, 3];
        let write_len = channel.write(&data).await.expect("write failed");
        assert_eq!(write_len, 3);

        stack_gap_mock::expect_call(stack_gap_mock::Call::Write {
            handle: stack_gap::Handle(1),
            data,
        })
        .await;
    }

    #[tokio::test]
    async fn test_channel_flush_pending() {
        let (mut channel, event_tx) = setup_test_channel().await;

        // Write some data to make flush block
        let data = vec![1, 2, 3];
        let write_len = channel.write(&data).await.expect("write failed");
        assert_eq!(write_len, 3);
        stack_gap_mock::expect_call(stack_gap_mock::Call::Write {
            handle: stack_gap::Handle(1),
            data,
        })
        .await;

        let mut flushed = false;
        std::future::poll_fn(|cx| {
            let mut channel_pin = std::pin::Pin::new(&mut channel);
            let res = channel_pin.as_mut().poll_flush(cx);
            if flushed {
                assert!(res.is_ready());
                Poll::Ready(())
            } else {
                assert!(res.is_pending());
                event_tx.send(stack_gap::Event::TxEmpty).unwrap();
                flushed = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;
    }

    #[tokio::test]
    async fn test_channel_write_congestion() {
        let (mut channel, event_tx) = setup_test_channel().await;

        // Write some data to make write_pending: true
        let data = vec![1, 2, 3];
        let write_len = channel.write(&data).await.expect("write failed");
        assert_eq!(write_len, 3);
        stack_gap_mock::expect_call(stack_gap_mock::Call::Write {
            handle: stack_gap::Handle(1),
            data,
        })
        .await;

        // 1. Inject Congested event
        event_tx.send(stack_gap::Event::Congested).unwrap();

        // 2. Poll flush once to process the Congested event
        std::future::poll_fn(|cx| {
            let mut channel_pin = std::pin::Pin::new(&mut channel);
            let res = channel_pin.as_mut().poll_flush(cx);
            assert!(res.is_pending());
            Poll::Ready(())
        })
        .await;

        // 3. Try to write, it should block
        std::future::poll_fn(|cx| {
            let mut channel_pin = std::pin::Pin::new(&mut channel);
            let res = channel_pin.as_mut().poll_write(cx, &[4, 5, 6]);
            assert!(res.is_pending());
            Poll::Ready(())
        })
        .await;

        // 4. Inject Uncongested
        event_tx.send(stack_gap::Event::Uncongested).unwrap();

        // 5. Write again, should succeed
        let write_res = channel.write(&[4, 5, 6]).await.expect("write failed");
        assert_eq!(write_res, 3);
        stack_gap_mock::expect_call(stack_gap_mock::Call::Write {
            handle: stack_gap::Handle(1),
            data: vec![4, 5, 6],
        })
        .await;

        // 6. Clean up the pending flush from step 2
        std::future::poll_fn(|cx| {
            let mut channel_pin = std::pin::Pin::new(&mut channel);
            let res = channel_pin.as_mut().poll_flush(cx);
            if res.is_ready() {
                Poll::Ready(())
            } else {
                event_tx.send(stack_gap::Event::TxEmpty).unwrap();
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;
    }

    #[tokio::test]
    async fn test_channel_shutdown() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let (mut channel, event_tx) = setup_test_channel().await;

                stack_gap_mock::queue_close_response(Ok(()));

                let mut shutdown_called = false;
                std::future::poll_fn(|cx| {
                    let mut channel_pin = std::pin::Pin::new(&mut channel);
                    let res = channel_pin.as_mut().poll_shutdown(cx);
                    if shutdown_called {
                        assert!(res.is_ready());
                        Poll::Ready(())
                    } else {
                        assert!(res.is_pending());
                        shutdown_called = true;
                        event_tx.send(stack_gap::Event::Closed(None)).unwrap();
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                })
                .await;

                stack_gap_mock::expect_call(stack_gap_mock::Call::Close {
                    handle: stack_gap::Handle(1),
                })
                .await;
            })
            .await;
    }

    #[tokio::test]
    async fn test_channel_closed_notification() {
        let (mut channel, event_tx) = setup_test_channel().await;

        // 1. Verify it is pending initially
        {
            let closed_fut = channel.closed();
            let mut closed_fut = std::pin::pin!(closed_fut);
            std::future::poll_fn(|cx| {
                assert!(closed_fut.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }

        // 2. Make write_pending: true by writing
        let data = vec![1, 2, 3];
        let write_len = channel.write(&data).await.expect("write failed");
        assert_eq!(write_len, 3);
        stack_gap_mock::expect_call(stack_gap_mock::Call::Write {
            handle: stack_gap::Handle(1),
            data,
        })
        .await;

        // 3. Inject Closed event
        event_tx.send(stack_gap::Event::Closed(None)).unwrap();

        // 4. Poll flush to process the event
        std::future::poll_fn(|cx| {
            let mut channel_pin = std::pin::Pin::new(&mut channel);
            let res = channel_pin.as_mut().poll_flush(cx);
            assert!(
                matches!(res, Poll::Ready(Err(ref e)) if e.to_string().contains("Channel closed"))
            );
            Poll::Ready(())
        })
        .await;

        // 5. Verify closed_fut created AFTER close resolves immediately
        let closed_fut = channel.closed();
        closed_fut.await;
    }
}
