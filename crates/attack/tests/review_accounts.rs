//! Fresh review, Dec 31 (REV-03 = SEAL-56). A server that never logs a key
//! rotation or device removal, and answers with a log index far beyond the
//! checkpoint, must be caught by `check_own_identity` within minutes.
//! Fixed in PR 31; this is its regression test.

mod evil;

use std::cell::RefCell;

use evil::{Device, PW, advance_clock, device, new_server, run, signup};
use sealstone_core::api;
use sealstone_core::client::{ClientError, Login, Result, Session, Transport};
use sealstone_core::fixed;
use sealstone_core::identity::IdentityRecord;
use sealstone_core::space::Role;

const FAR: u64 = 1 << 62;

/// Sara's browser, through a server that accepts her rotation but never logs it.
struct Hide<'a> {
    inner: &'a Device,
    rec: RefCell<Option<IdentityRecord>>,
}

impl Transport for Hide<'_> {
    async fn get(&self, path: &str) -> Result<Vec<u8>> {
        if let Some(r) = self.rec.borrow().clone() {
            if path == "/identities/sara" {
                return Ok(fixed::encode(&api::IdentityLookup { record: r, log_index: FAR }));
            }
            if path.starts_with("/identities/sara/history") {
                return Ok(fixed::encode(&api::IdentityHistory { records: vec![api::IdentityLookup { record: r, log_index: FAR }] }));
            }
        }
        self.inner.get(path).await
    }
    async fn post(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        if path == "/identity/rotate" {
            let r: api::IdentityRotate = fixed::decode(&body).unwrap();
            *self.rec.borrow_mut() = Some(r.record);
            return Ok(fixed::encode(&api::IdentityUpdated { log_index: FAR }));
        }
        self.inner.post(path, body).await
    }
    async fn put(&self, path: &str, body: Vec<u8>) -> Result<Vec<u8>> {
        self.inner.put(path, body).await
    }
    async fn delete(&self, path: &str) -> Result<Vec<u8>> {
        self.inner.delete(path).await
    }
}

#[test]
fn seal56_unlogged_device_removal_is_noticed() {
    run(async {
        let (srv, cfg) = new_server();
        let (sd, ad) = (device(&srv), device(&srv));
        let (mut sara, _laptop) = signup(&sd, &cfg, "sara").await;
        let (mut ali, _) = signup(&ad, &cfg, "ali").await;
        let fin = sara.create_space(&sd, "Finance").await.unwrap();
        sara.share(&sd, &fin, "ali", Role::Editor).await.unwrap();
        ali.sync_all(&ad).await.unwrap();

        // Sara approves a phone, which is later stolen.
        let pd = device(&srv);
        let Ok(Login::NeedsApproval(mut pending)) = Session::login(&pd, cfg.clone(), "sara", PW, None).await else { panic!() };
        let code = pending.request_device(&pd, "Phone").await.unwrap();
        let reqs = sara.pending_devices(&sd).await.unwrap();
        sara.approve_device(&sd, &reqs[0], &code).await.unwrap();
        let (mut phone, phone_dev) = pending.poll(&pd).await.unwrap().unwrap();
        phone.sync_all(&pd).await.unwrap();

        // Sara removes the phone (new keys). The server pretends to accept it.
        let hide = Hide { inner: &sd, rec: RefCell::new(None) };
        let r = sara.rotate_keys(&hide, PW, &[phone_dev.device_id]).await;
        println!("rotate_keys -> {r:?}");

        // Time passes and the log grows: within a few minutes Sara's device
        // must say her new keys were never logged.
        advance_clock(600);
        ali.upload(&ad, &fin, None, "secret.txt", "text/plain", 1, b"after the removal").await.unwrap();
        let _ = sara.refresh_log(&hide).await;
        let seen = sara.check_own_identity(&hide).await;
        assert!(seen.is_err(), "ten minutes on, the device removal is still not logged and Sara's device doesn't notice");
        let _ = (phone, ClientError::NotFound);
    });
}
