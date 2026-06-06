//! Mocked implementation of GattCallbacks for use in test

use crate::gatt::callbacks::{GattCallbacks, GattWriteType, TransactionDecision};
use crate::gatt::ffi::AttributeBackingType;
use crate::gatt::ids::{AttHandle, ConnectionId, TransactionId};
use crate::gatt::server::IndicationError;
use tokio::sync::mpsc::{self, UnboundedReceiver, unbounded_channel};

/// Routes calls to GattCallbacks into a channel of MockCallbackEvents
pub struct MockCallbacks(mpsc::UnboundedSender<MockCallbackEvents>);

impl MockCallbacks {
    /// Constructor. Returns self and the RX side of the associated channel.
    pub fn new() -> (Self, UnboundedReceiver<MockCallbackEvents>) {
        let (tx, rx) = unbounded_channel();
        (Self(tx), rx)
    }
}

/// Events representing calls to GattCallbacks
#[derive(Debug)]
#[allow(clippy::enum_variant_names)]
pub enum MockCallbackEvents {
    /// GattCallbacks#on_server_read_characteristic invoked
    OnServerRead(ConnectionId, TransactionId, AttHandle, AttributeBackingType, u32),
    /// GattCallbacks#on_server_write_characteristic invoked
    OnServerWrite(
        ConnectionId,
        TransactionId,
        AttHandle,
        AttributeBackingType,
        GattWriteType,
        Vec<u8>,
    ),
    /// GattCallbacks#on_indication_sent_confirmation invoked
    #[allow(dead_code)]
    OnIndicationSentConfirmation(ConnectionId, Result<(), IndicationError>),
    /// GattCallbacks#on_execute invoked
    #[allow(dead_code)]
    OnExecute(ConnectionId, TransactionId, TransactionDecision),
}

impl GattCallbacks for MockCallbacks {
    fn on_server_read(
        &self,
        conn_id: ConnectionId,
        trans_id: TransactionId,
        handle: AttHandle,
        attr_type: AttributeBackingType,
        offset: u32,
    ) {
        self.0
            .send(MockCallbackEvents::OnServerRead(conn_id, trans_id, handle, attr_type, offset))
            .unwrap();
    }

    fn on_server_write(
        &self,
        conn_id: ConnectionId,
        trans_id: TransactionId,
        handle: AttHandle,
        attr_type: AttributeBackingType,
        write_type: GattWriteType,
        value: &[u8],
    ) {
        self.0
            .send(MockCallbackEvents::OnServerWrite(
                conn_id,
                trans_id,
                handle,
                attr_type,
                write_type,
                value.to_vec(),
            ))
            .unwrap();
    }

    fn on_indication_sent_confirmation(
        &self,
        conn_id: ConnectionId,
        result: Result<(), IndicationError>,
    ) {
        self.0.send(MockCallbackEvents::OnIndicationSentConfirmation(conn_id, result)).unwrap();
    }

    fn on_execute(
        &self,
        conn_id: ConnectionId,
        trans_id: TransactionId,
        decision: TransactionDecision,
    ) {
        self.0.send(MockCallbackEvents::OnExecute(conn_id, trans_id, decision)).unwrap()
    }
}
