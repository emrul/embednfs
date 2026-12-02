use bytes::BytesMut;

use crate::xdr::XdrEncode;

use super::*;

#[derive(Debug)]
/// Layout-specific device address returned by GETDEVICEINFO.
pub struct DeviceAddr4 {
    /// Parallel NFS layout type that determines how to decode the opaque payload.
    pub layout_type: u32,
    /// Layout-specific XDR address bytes.
    pub addr_body: bytes::Bytes,
}

impl XdrEncode for DeviceAddr4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.layout_type.encode(dst);
        self.addr_body.encode(dst);
    }
}

#[derive(Debug)]
/// Layout-specific XDR content describing data placement.
pub struct LayoutContent4 {
    /// Parallel NFS layout type that determines how to decode the opaque payload.
    pub layout_type: u32,
    /// Layout-specific XDR content bytes.
    pub body: bytes::Bytes,
}

impl XdrEncode for LayoutContent4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.layout_type.encode(dst);
        self.body.encode(dst);
    }
}

#[derive(Debug)]
/// A byte-range segment of a parallel NFS layout.
pub struct Layout4 {
    /// First byte covered by the segment.
    pub offset: Offset4,
    /// Length of the segment in bytes.
    pub length: Length4,
    /// Layout I/O mode describing permitted access to the segment.
    pub iomode: u32,
    /// Layout-specific mapping for the segment.
    pub content: LayoutContent4,
}

impl XdrEncode for Layout4 {
    fn encode(&self, dst: &mut BytesMut) {
        self.offset.encode(dst);
        self.length.encode(dst);
        self.iomode.encode(dst);
        self.content.encode(dst);
    }
}

#[derive(Debug)]
/// Whether LAYOUTCOMMIT changed the file size.
pub enum Newsize4 {
    /// The file size did not change.
    Unchanged,
    /// The file has the supplied new size in bytes.
    Size(Length4),
}

impl XdrEncode for Newsize4 {
    fn encode(&self, dst: &mut BytesMut) {
        match self {
            Newsize4::Unchanged => false.encode(dst),
            Newsize4::Size(size) => {
                true.encode(dst);
                size.encode(dst);
            }
        }
    }
}

#[derive(Debug)]
/// Details returned when the server grants a read-only directory delegation.
pub struct GetDirDelegationResOk4 {
    /// Verifier to use with the directory or device-list cookie.
    pub cookieverf: Verifier4,
    /// Stateid for the granted delegation or layout.
    pub stateid: Stateid4,
    /// Notification types the server will report to the client.
    pub notification: Bitmap4,
    /// Attributes covered by the delegation for directory children.
    pub child_attributes: Bitmap4,
    /// Attributes covered by the delegation for the directory itself.
    pub dir_attributes: Bitmap4,
}

#[derive(Debug)]
/// Result payload for a successful GET_DIR_DELEGATION call.
pub enum GetDirDelegationRes4 {
    /// The server granted a directory delegation.
    Ok(GetDirDelegationResOk4),
    /// The server could not grant a directory delegation now.
    Unavail {
        /// Whether the server will notify the client when a directory delegation is available.
        will_signal_deleg_avail: bool,
    },
}

#[derive(Debug)]
/// Result payload for GETDEVICEINFO, including the reply size hint.
pub enum GetDeviceInfoRes4 {
    /// Device address and supported notifications.
    Ok {
        /// Address of the requested device.
        device_addr: DeviceAddr4,
        /// Notification types the server will report to the client.
        notification: Bitmap4,
    },
    /// The client's maximum reply size was too small.
    TooSmall {
        /// Minimum reply size needed to return the device information.
        mincount: Count4,
    },
}

#[derive(Debug)]
/// One page of device identifiers for a layout type.
pub struct GetDeviceListResOk4 {
    /// Opaque cookie to continue the device listing.
    pub cookie: u64,
    /// Verifier to use with the directory or device-list cookie.
    pub cookieverf: Verifier4,
    /// Device identifiers included in this page.
    pub deviceid_list: Vec<Deviceid4>,
    /// Whether the server reached the end of the device list.
    pub eof: bool,
}

#[derive(Debug)]
/// Successful LAYOUTCOMMIT result.
pub struct LayoutCommitResOk4 {
    /// Whether the operation changed the file's size and the resulting size.
    pub newsize: Newsize4,
}

#[derive(Debug)]
/// Successful LAYOUTGET result with one or more layout segments.
pub struct LayoutGetResOk4 {
    /// Whether the client should return the layout when the file closes.
    pub return_on_close: bool,
    /// Stateid for the granted delegation or layout.
    pub stateid: Stateid4,
    /// Layout segments granted by the server.
    pub layout: Vec<Layout4>,
}

#[derive(Debug)]
/// Layout grant or retry information from LAYOUTGET.
pub enum LayoutGetRes4 {
    /// The server granted the enclosed layout.
    Ok(LayoutGetResOk4),
    /// The layout is temporarily unavailable.
    LayoutTryLater {
        /// Whether the server will notify the client when the layout is available.
        will_signal_layout_avail: bool,
    },
}

#[derive(Debug)]
/// Whether LAYOUTRETURN left a layout stateid for remaining segments.
pub enum LayoutReturnStateid4 {
    /// No layout stateid remains after the return.
    None,
    /// Stateid of the layout segments still held by the client.
    Some(Stateid4),
}

#[derive(Debug)]
/// Successful SET_SSV result.
pub struct SetSsvResOk4 {
    /// Result digest computed using the updated Secret State Verifier.
    pub digest: bytes::Bytes,
}
