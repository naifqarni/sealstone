//! The one boundary between the screens and everything that touches keys.
//!
//! Screens only ever see names, sizes, roles and verification results. Key
//! material, plaintext keys and signatures stay behind this trait, inside the
//! Sealstone core (which runs in a dedicated worker in the real client). The
//! in-memory [`fake::FakeClient`] lets every screen be built and tested
//! before the core and server are wired in.

pub mod fake;
pub mod stream;
pub mod worker;

use async_trait::async_trait;
use std::rc::Rc;

pub use crate::protocol::*;

/// Why Sealstone stopped: the server contradicted this browser's memory of
/// the log, or it showed other keys for the signed-in person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alarm {
    History,
    Identity,
    /// The account's keys changed elsewhere; sign in again. True when the
    /// recovery code was used.
    AccountChanged(bool),
}

thread_local! {
    static ALARM: std::cell::RefCell<Option<Rc<dyn Fn(Alarm)>>> = const { std::cell::RefCell::new(None) };
}

/// Called by the app once; every reply that means "stop" goes through it,
/// whichever screen asked.
pub fn on_alarm(f: Rc<dyn Fn(Alarm)>) {
    ALARM.with(|a| *a.borrow_mut() = Some(f));
}

thread_local! {
    static CHANGED: std::cell::RefCell<Option<Rc<dyn Fn(Option<String>)>>> = const { std::cell::RefCell::new(None) };
}

/// Called by the app once: someone else changed a space (None: which
/// spaces you're in). Lists reload, and the reload checks the log.
pub fn on_change(f: Rc<dyn Fn(Option<String>)>) {
    CHANGED.with(|a| *a.borrow_mut() = Some(f));
}

pub(crate) fn changed(space: Option<String>) {
    if let Some(f) = CHANGED.with(|a| a.borrow().clone()) {
        f(space);
    }
}

pub(crate) fn raise(e: &ClientError) {
    let kind = match e {
        ClientError::TrustConflict => Alarm::History,
        ClientError::Impersonation => Alarm::Identity,
        ClientError::AccountChanged(by_recovery) => Alarm::AccountChanged(*by_recovery),
        _ => return,
    };
    if let Some(f) = ALARM.with(|a| a.borrow().clone()) {
        f(kind);
    }
}

#[async_trait(?Send)]
pub trait DriveClient {
    // Account
    async fn current(&self) -> Option<Account>;
    /// Creates the account and makes this browser its first device.
    /// Returns the recovery code, shown once, and which group (1 to 8) the
    /// person must type back to show they kept it.
    async fn create_account(&self, username: &str, password: &str, invite: Option<&str>) -> Result<(Account, String, u8)>;
    async fn confirm_code(&self, group: u8, typed: &str) -> bool;
    async fn sign_in(&self, username: &str, password: &str) -> Result<SignedIn>;
    /// For a browser waiting for approval: the code to show, and when it expires.
    async fn request_device(&self) -> Result<(String, u64)>;
    async fn poll_device(&self) -> Result<Option<Account>>;
    async fn cancel_pending(&self);
    /// Opens the account with the recovery code and sets a new password.
    /// Returns a new recovery code (the old one stops working) to confirm.
    async fn recover(&self, username: &str, code: &str, new_password: &str, keep_devices: bool) -> Result<(Account, String, u8)>;
    /// `forget` also deletes this browser's keys, so it must be approved again.
    async fn sign_out(&self, forget: bool);
    async fn devices(&self) -> Result<Vec<Device>>;
    /// Makes new account keys without that device; needs the password.
    async fn remove_device(&self, id: &str, password: &str) -> Result<()>;
    /// New account keys ("my keys may have leaked"); needs the password.
    async fn rotate_keys(&self, password: &str) -> Result<()>;
    async fn key_changes(&self) -> Result<Vec<KeyChange>>;
    async fn held(&self) -> Result<Vec<Held>>;
    async fn let_back_in(&self, space: &str, old: &str) -> Result<()>;
    async fn notices(&self) -> Result<Notices>;
    async fn clear_key_changes(&self);
    async fn clear_lost_spaces(&self);
    async fn device_requests(&self) -> Result<Vec<DeviceRequest>>;
    async fn approve_device(&self, id: &str, code: &str) -> Result<()>;
    async fn sessions(&self) -> Result<Vec<Session>>;
    async fn end_session(&self, id: &str) -> Result<()>;
    /// Sign-in history, newest first; `before` pages back.
    async fn signin_history(&self, before: Option<u64>) -> Result<SigninPage>;
    /// Replaces the recovery code; returns it and the group to confirm.
    async fn new_recovery_code(&self, password: &str, current_code: &str) -> Result<(String, u8)>;
    async fn change_password(&self, old: &str, new: &str) -> Result<()>;
    /// How hard a password is to guess (0 to 4), and whether sign-up will
    /// accept it. Runs in the worker; the page never scores passwords.
    async fn password_strength(&self, password: &str, username: &str) -> (u8, bool);
    /// Looks a person up and checks their identity's inclusion proof.
    async fn find_person(&self, username: &str) -> Result<Person>;

    // Spaces and files
    async fn spaces(&self) -> Result<Vec<Space>>;
    async fn create_space(&self, name: &str) -> Result<Space>;
    /// What others shared with you.
    async fn shared_with_me(&self) -> Result<Vec<Item>>;
    /// Shares an item of your own files with someone; it stays where it is.
    async fn share_item(&self, item: &Item, username: &str, role: Role) -> Result<Space>;
    async fn list(&self, space: &str, folder: Option<&str>) -> Result<Vec<Item>>;
    async fn path(&self, space: &str, folder: Option<&str>) -> Result<Vec<Crumb>>;
    async fn create_folder(&self, space: &str, parent: Option<&str>, name: &str) -> Result<Item>;
    async fn upload(&self, space: &str, parent: Option<&str>, name: &str, mime: &str, bytes: Vec<u8>, progress: Rc<dyn Fn(f64)>) -> Result<Item>;
    /// Uploads a browser File. The real client passes the File to the
    /// worker, which reads and encrypts it chunk by chunk. `ticket` (not 0)
    /// names the transfer for [`DriveClient::cancel`].
    async fn upload_file(&self, space: &str, parent: Option<&str>, file: web_sys::File, progress: Rc<dyn Fn(f64)>, ticket: u32) -> Result<Item> {
        let _ = ticket;
        let name = file.name();
        let mime = crate::pages::guess_mime(&name, &file.type_());
        let buf = wasm_bindgen_futures::JsFuture::from(file.array_buffer()).await.map_err(|_| ClientError::Other("could not read the file".into()))?;
        let bytes = js_sys::Uint8Array::new(&buf).to_vec();
        self.upload(space, parent, &name, &mime, bytes, progress).await
    }
    /// The whole file, checked, for previews.
    async fn download(&self, item: &Item) -> Result<Vec<u8>>;
    /// The checked file as a Blob, for saving. Only checked bytes are in
    /// it, and it is returned only after the whole-file check.
    async fn download_blob(&self, item: &Item, progress: Rc<dyn Fn(f64)>, ticket: u32) -> Result<web_sys::Blob> {
        let _ = ticket;
        let bytes = self.download(item).await?;
        progress(1.0);
        let parts = js_sys::Array::of1(&js_sys::Uint8Array::from(bytes.as_slice()));
        web_sys::Blob::new_with_u8_array_sequence(&parts).map_err(|_| ClientError::Other("blob".into()))
    }
    /// Sends the checked chunks to the download service worker's port as it
    /// asks for them (see client::stream). Not every client can.
    async fn download_stream(&self, item: &Item, port: web_sys::MessagePort, progress: Rc<dyn Fn(f64)>, ticket: u32) -> Result<()> {
        let _ = (item, port, progress, ticket);
        Err(ClientError::Other("streaming not supported".into()))
    }
    /// Files in a zip of these items and its exact size.
    async fn zip_plan(&self, space: &str, nodes: &[String]) -> Result<(u64, u64)> {
        let _ = (space, nodes);
        Err(ClientError::Other("zip not supported".into()))
    }
    /// The items as one zip: streamed to `port`, or (None) as a Blob.
    async fn download_zip(
        &self,
        space: &str,
        nodes: &[String],
        port: Option<web_sys::MessagePort>,
        progress: Rc<dyn Fn(f64)>,
        ticket: u32,
    ) -> Result<Option<web_sys::Blob>> {
        let _ = (space, nodes, port, progress, ticket);
        Err(ClientError::Other("zip not supported".into()))
    }
    /// Stops the transfer with this ticket; it then fails with Cancelled.
    /// Past the point where an upload is being recorded it finishes anyway.
    fn cancel(&self, ticket: u32) {
        let _ = ticket;
    }
    async fn rename(&self, item: &Item, name: &str) -> Result<()>;
    async fn move_to(&self, item: &Item, folder: Option<&str>) -> Result<()>;
    async fn delete(&self, item: &Item) -> Result<()>;
    /// Items in a space's trash.
    async fn trashed(&self, space: &str) -> Result<Vec<Item>>;
    /// Puts a trashed item back where it was (or at the top, if that
    /// folder is gone too).
    async fn restore(&self, item: &Item) -> Result<()>;
    /// Deletes a trashed item for good, for everyone.
    async fn purge(&self, item: &Item) -> Result<()>;
    /// The folder `name` under `parent`, made if it doesn't exist yet.
    async fn ensure_folder(&self, space: &str, parent: Option<&str>, name: &str) -> Result<Item>;
    async fn integrity(&self, space: &str) -> Result<Integrity>;

    // Sharing
    async fn members(&self, space: &str) -> Result<Vec<Member>>;
    async fn add_member(&self, space: &str, username: &str, role: Role) -> Result<()>;
    async fn change_role(&self, space: &str, username: &str, role: Role) -> Result<()>;
    async fn remove_member(&self, space: &str, username: &str) -> Result<()>;
}

pub type Client = Rc<dyn DriveClient>;
