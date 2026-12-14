//! Wintun adapters on Windows. The functions come from wintun.dll, which has
//! to be next to hans.exe and installs the driver on first use.

use super::TunDevice;
use crate::os_error::context;
use sha1::{Digest, Sha1};
use std::cell::Cell;
use std::ffi::{CStr, c_void};
use std::io::{self, ErrorKind};
use std::net::Ipv4Addr;
use std::{mem, ptr};
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_HANDLE_EOF, ERROR_NO_MORE_ITEMS, ERROR_NOT_FOUND,
    ERROR_OBJECT_ALREADY_EXISTS, HANDLE, HMODULE, WIN32_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateUnicastIpAddressEntry, DeleteUnicastIpAddressEntry, GetIpInterfaceEntry,
    InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, MIB_IPINTERFACE_ROW,
    MIB_UNICASTIPADDRESS_ROW, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{AF_INET, IpDadStatePreferred};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
    LoadLibraryExW,
};
use windows_sys::core::GUID;

/// Name of the adapter if none is given.
const DEFAULT_NAME: &str = "hans";

/// Size of each ring buffer shared with the driver. Wintun requires a power of
/// two from 128 KiB to 64 MiB.
const RING_CAPACITY: u32 = 0x40_0000;

/// Longest adapter name in UTF-16 code units, without the terminating NUL.
const MAX_NAME_LEN: usize = 127;

type AdapterHandle = *mut c_void;
type SessionHandle = *mut c_void;

/// The functions of wintun.dll that Hans uses, see wintun.h.
#[allow(clippy::struct_field_names)]
struct Wintun {
    create_adapter: unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> AdapterHandle,
    close_adapter: unsafe extern "system" fn(AdapterHandle),
    get_adapter_luid: unsafe extern "system" fn(AdapterHandle, *mut NET_LUID_LH),
    start_session: unsafe extern "system" fn(AdapterHandle, u32) -> SessionHandle,
    end_session: unsafe extern "system" fn(SessionHandle),
    get_read_wait_event: unsafe extern "system" fn(SessionHandle) -> HANDLE,
    receive_packet: unsafe extern "system" fn(SessionHandle, *mut u32) -> *mut u8,
    release_receive_packet: unsafe extern "system" fn(SessionHandle, *const u8),
    allocate_send_packet: unsafe extern "system" fn(SessionHandle, u32) -> *mut u8,
    send_packet: unsafe extern "system" fn(SessionHandle, *const u8),
}

impl Wintun {
    /// Loads wintun.dll from the directory of hans.exe. It stays loaded until
    /// the process ends.
    fn load() -> io::Result<Self> {
        let path = wide("wintun.dll");
        // SAFETY: The path is NUL-terminated. Only the application directory
        // and System32 are searched, not the current directory.
        let module = unsafe {
            LoadLibraryExW(
                path.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(context(
                io::Error::last_os_error(),
                "failed to load wintun.dll, which has to be next to hans.exe",
            ));
        }

        // SAFETY: Each field's type is the signature that wintun.h declares.
        unsafe {
            Ok(Self {
                create_adapter: function(module, c"WintunCreateAdapter")?,
                close_adapter: function(module, c"WintunCloseAdapter")?,
                get_adapter_luid: function(module, c"WintunGetAdapterLUID")?,
                start_session: function(module, c"WintunStartSession")?,
                end_session: function(module, c"WintunEndSession")?,
                get_read_wait_event: function(module, c"WintunGetReadWaitEvent")?,
                receive_packet: function(module, c"WintunReceivePacket")?,
                release_receive_packet: function(module, c"WintunReleaseReceivePacket")?,
                allocate_send_packet: function(module, c"WintunAllocateSendPacket")?,
                send_packet: function(module, c"WintunSendPacket")?,
            })
        }
    }
}

/// Looks up a function of wintun.dll.
///
/// # Safety
///
/// `F` must be the function pointer type of the named function.
unsafe fn function<F: Copy>(module: HMODULE, name: &CStr) -> io::Result<F> {
    // SAFETY: The module is loaded and the name is NUL-terminated.
    let address = unsafe { GetProcAddress(module, name.as_ptr().cast()) }.ok_or_else(|| {
        context(
            io::Error::last_os_error(),
            &format!("failed to find {} in wintun.dll", name.to_string_lossy()),
        )
    })?;
    // SAFETY: The caller guarantees that `F` is the function's pointer type,
    // which has the same size as any function pointer.
    Ok(unsafe { mem::transmute_copy(&address) })
}

/// A Wintun adapter with a running session. Dropping it removes the adapter.
pub struct Device {
    wintun: Wintun,
    adapter: AdapterHandle,
    session: SessionHandle,
    luid: NET_LUID_LH,
    read_event: HANDLE,
    /// Whether the last read returned a packet.
    may_have_more: Cell<bool>,
}

impl TunDevice {
    /// Returns the event that Wintun signals when packets arrive. It is only
    /// meant to be waited for once a read found no packet.
    pub fn read_event(&self) -> HANDLE {
        self.device.read_event
    }

    /// Returns whether the last read returned a packet, so that more may be
    /// waiting.
    pub fn may_have_more(&self) -> bool {
        self.device.may_have_more.get()
    }
}

/// Returns whether writing to the device failed only because Wintun's ring
/// buffer was full, which is transient.
pub fn is_short_of_buffers(err: &io::Error) -> bool {
    last_win32_error(err) == Some(ERROR_BUFFER_OVERFLOW)
}

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: The handles are valid and not used afterwards.
        unsafe {
            if !self.session.is_null() {
                (self.wintun.end_session)(self.session);
            }
            (self.wintun.close_adapter)(self.adapter);
        }
    }
}

/// Creates a Wintun adapter with the given name, `hans` by default, and starts
/// a session on it.
pub fn open(name: Option<&str>) -> io::Result<(Device, String)> {
    let name = name.unwrap_or(DEFAULT_NAME);
    let wide_name = wide(name);
    if name.contains('\0') || wide_name.len() - 1 > MAX_NAME_LEN {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid adapter name \"{name}\", it can have at most {MAX_NAME_LEN} characters"
            ),
        ));
    }

    let wintun = Wintun::load()?;
    let tunnel_type = wide("hans");
    let guid = adapter_guid(name);

    // The first adapter installs the Wintun driver, which can take a while.
    log::info!("creating network adapter {name}");
    // SAFETY: The strings are NUL-terminated and the GUID is valid.
    let adapter = unsafe {
        (wintun.create_adapter)(wide_name.as_ptr(), tunnel_type.as_ptr(), &raw const guid)
    };
    if adapter.is_null() {
        return Err(context(
            io::Error::last_os_error(),
            "failed to create Wintun adapter",
        ));
    }

    let mut device = Device {
        wintun,
        adapter,
        session: ptr::null_mut(),
        // SAFETY: A LUID is a plain integer.
        luid: unsafe { mem::zeroed() },
        read_event: ptr::null_mut(),
        may_have_more: Cell::new(false),
    };

    // SAFETY: The adapter is valid, and the LUID has room for the result.
    unsafe { (device.wintun.get_adapter_luid)(adapter, &raw mut device.luid) };

    // SAFETY: The adapter is valid, and the capacity is in Wintun's range.
    device.session = unsafe { (device.wintun.start_session)(adapter, RING_CAPACITY) };
    if device.session.is_null() {
        return Err(context(
            io::Error::last_os_error(),
            "failed to start Wintun session",
        ));
    }

    // SAFETY: The session is valid. The event belongs to it and must not be
    // closed.
    device.read_event = unsafe { (device.wintun.get_read_wait_event)(device.session) };

    Ok((device, name.to_owned()))
}

/// Returns a GUID for the adapter that stays the same for a name, so that
/// Windows recognizes the network again instead of adding a new one on every
/// run. It is a version 5 UUID: SHA-1 of the name, with the version and
/// variant bits set.
fn adapter_guid(name: &str) -> GUID {
    let hash = Sha1::digest(format!("hans adapter {name}"));
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&hash[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    GUID::from_u128(u128::from_be_bytes(bytes))
}

/// Sets the adapter's address with the /24 network on the link, replacing
/// `old_address`, and sets the MTU.
pub fn configure(
    device: &Device,
    _name: &str,
    old_address: Option<Ipv4Addr>,
    address: Ipv4Addr,
    mtu: u16,
) -> io::Result<()> {
    if let Some(old_address) = old_address {
        let row = address_row(device, old_address);
        // SAFETY: The row is initialized.
        match unsafe { DeleteUnicastIpAddressEntry(&raw const row) } {
            0 | ERROR_NOT_FOUND => {}
            err => return Err(win32_error(err, "failed to remove old address")),
        }
    }

    let row = address_row(device, address);
    // SAFETY: The row is initialized.
    match unsafe { CreateUnicastIpAddressEntry(&raw const row) } {
        0 | ERROR_OBJECT_ALREADY_EXISTS => {}
        err => return Err(win32_error(err, "failed to set address")),
    }

    // SAFETY: `MIB_IPINTERFACE_ROW` is a C struct, all zeros is a valid value.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { mem::zeroed() };
    // SAFETY: The row is valid.
    unsafe { InitializeIpInterfaceEntry(&raw mut row) };
    row.Family = AF_INET;
    row.InterfaceLuid = device.luid;
    // SAFETY: The row is initialized.
    match unsafe { GetIpInterfaceEntry(&raw mut row) } {
        0 => {}
        err => return Err(win32_error(err, "failed to get interface settings")),
    }
    row.NlMtu = u32::from(mtu);
    // SetIpInterfaceEntry requires 0 for IPv4.
    row.SitePrefixLength = 0;
    // SAFETY: The row is initialized.
    match unsafe { SetIpInterfaceEntry(&raw mut row) } {
        0 => Ok(()),
        err => Err(win32_error(err, "failed to set MTU")),
    }
}

/// Returns the row for an address of the adapter, with the /24 network on the
/// link. The adapter is a layer 3 device, so the address needs no duplicate
/// detection.
fn address_row(device: &Device, address: Ipv4Addr) -> MIB_UNICASTIPADDRESS_ROW {
    // SAFETY: `MIB_UNICASTIPADDRESS_ROW` is a C struct, all zeros is a valid
    // value.
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { mem::zeroed() };
    // SAFETY: The row is valid.
    unsafe { InitializeUnicastIpAddressEntry(&raw mut row) };
    row.InterfaceLuid = device.luid;
    row.Address.Ipv4.sin_family = AF_INET;
    row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from(address).to_be();
    row.OnLinkPrefixLength = 24;
    row.DadState = IpDadStatePreferred;
    row
}

/// Reads one packet into `buffer`. Returns `WouldBlock` if none is waiting.
pub fn read(device: &Device, buffer: &mut [u8]) -> io::Result<usize> {
    let mut size = 0;
    // SAFETY: The session is valid, and `size` has room for the result.
    let packet = unsafe { (device.wintun.receive_packet)(device.session, &raw mut size) };
    if packet.is_null() {
        device.may_have_more.set(false);
        let err = io::Error::last_os_error();
        return Err(match last_win32_error(&err) {
            Some(ERROR_NO_MORE_ITEMS) => ErrorKind::WouldBlock.into(),
            Some(ERROR_HANDLE_EOF) => {
                io::Error::new(ErrorKind::UnexpectedEof, "the Wintun adapter went away")
            }
            _ => context(err, "failed to receive packet"),
        });
    }
    device.may_have_more.set(true);

    let len = buffer.len().min(size as usize);
    // SAFETY: Wintun's packet is `size` bytes long and stays valid until it is
    // released.
    unsafe {
        ptr::copy_nonoverlapping(packet, buffer.as_mut_ptr(), len);
        (device.wintun.release_receive_packet)(device.session, packet);
    }
    Ok(len)
}

/// Writes one packet.
pub fn write(device: &Device, packet: &[u8]) -> io::Result<()> {
    let size = u32::try_from(packet.len()).expect("packet should fit in u32");
    // SAFETY: The session is valid.
    let buffer = unsafe { (device.wintun.allocate_send_packet)(device.session, size) };
    if buffer.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Wintun's buffer is `size` bytes long, and sending it hands it
    // back.
    unsafe {
        ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
        (device.wintun.send_packet)(device.session, buffer);
    }
    Ok(())
}

/// Returns `s` as a NUL-terminated UTF-16 string.
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// Returns the Win32 error code of an OS error.
fn last_win32_error(err: &io::Error) -> Option<WIN32_ERROR> {
    err.raw_os_error()
        .and_then(|code| WIN32_ERROR::try_from(code).ok())
}

/// Turns an error code returned by an IP Helper function into an error.
fn win32_error(code: WIN32_ERROR, message: &str) -> io::Error {
    #[allow(clippy::cast_possible_wrap)]
    context(io::Error::from_raw_os_error(code as i32), message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_is_a_version_5_uuid() {
        let guid = adapter_guid("hans");
        assert_eq!(guid.data3 >> 12, 5);
        assert_eq!(guid.data4[0] >> 6, 0b10);
        assert_ne!(adapter_guid("hans").data1, adapter_guid("hans2").data1);
    }
}
