//! Keeps the core's `local_unlock` bytes across page reloads, in
//! IndexedDB, sealed with a non-extractable AES-GCM key that also lives
//! in IndexedDB. The page can't read either; script can only use the key
//! through WebCrypto. The bytes are useless without the server-held
//! unlock secret of a live session, and are deleted on sign-out.

use js_sys::{Array, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;

const DB: &str = "sealstone";
const STORE: &str = "unlock";

fn scope() -> web_sys::WorkerGlobalScope {
    js_sys::global().unchecked_into()
}

fn request(req: &web_sys::IdbRequest) -> Promise {
    let req = req.clone();
    Promise::new(&mut |resolve, reject| {
        let r2 = req.clone();
        let ok = Closure::once_into_js(move |_e: JsValue| {
            let _ = resolve.call1(&JsValue::NULL, &r2.result().unwrap_or(JsValue::UNDEFINED));
        });
        let err = Closure::once_into_js(move |_e: JsValue| {
            let _ = reject.call0(&JsValue::NULL);
        });
        req.set_onsuccess(Some(ok.unchecked_ref()));
        req.set_onerror(Some(err.unchecked_ref()));
    })
}

async fn open() -> Result<web_sys::IdbDatabase, JsValue> {
    let factory = scope().indexed_db()?.ok_or("no indexeddb")?;
    let req = factory.open_with_u32(DB, 1)?;
    let upgrade = Closure::once_into_js(move |e: web_sys::IdbVersionChangeEvent| {
        if let Some(t) = e.target() {
            if let Ok(r) = t.dyn_into::<web_sys::IdbOpenDbRequest>() {
                if let Ok(db) = r.result().and_then(|d| d.dyn_into::<web_sys::IdbDatabase>()) {
                    let _ = db.create_object_store(STORE);
                }
            }
        }
    });
    req.set_onupgradeneeded(Some(upgrade.unchecked_ref()));
    let db = JsFuture::from(request(&req)).await?;
    db.dyn_into()
}

async fn tx_get(key: &str) -> Result<JsValue, JsValue> {
    let db = open().await?;
    let tx = db.transaction_with_str(STORE)?;
    let r = tx.object_store(STORE)?.get(&key.into())?;
    JsFuture::from(request(&r)).await
}

async fn tx_put(key: &str, value: &JsValue) -> Result<(), JsValue> {
    let db = open().await?;
    let tx = db.transaction_with_str_and_mode(STORE, web_sys::IdbTransactionMode::Readwrite)?;
    let r = tx.object_store(STORE)?.put_with_key(value, &key.into())?;
    JsFuture::from(request(&r)).await?;
    Ok(())
}

fn subtle() -> Result<web_sys::SubtleCrypto, JsValue> {
    Ok(scope().crypto()?.subtle())
}

fn aes() -> Object {
    let o = Object::new();
    let _ = Reflect::set(&o, &"name".into(), &"AES-GCM".into());
    o
}

async fn key() -> Result<web_sys::CryptoKey, JsValue> {
    let k = tx_get("key").await?;
    if let Ok(k) = k.clone().dyn_into::<web_sys::CryptoKey>() {
        return Ok(k);
    }
    let params = aes();
    let _ = Reflect::set(&params, &"length".into(), &256.into());
    let usages = Array::of2(&"encrypt".into(), &"decrypt".into());
    // extractable = false: script can use the key but never read it.
    let k = JsFuture::from(subtle()?.generate_key_with_object(&params, false, &usages)?).await?;
    tx_put("key", &k).await?;
    k.dyn_into()
}

pub async fn save(bytes: &[u8]) -> Result<(), JsValue> {
    let k = key().await?;
    let iv = Uint8Array::new_with_length(12);
    scope().crypto()?.get_random_values_with_array_buffer_view(&iv)?;
    let params = aes();
    let _ = Reflect::set(&params, &"iv".into(), &iv);
    let mut data = bytes.to_vec();
    let ct = JsFuture::from(subtle()?.encrypt_with_object_and_u8_array(&params, &k, &mut data)?).await?;
    let rec = Object::new();
    let _ = Reflect::set(&rec, &"iv".into(), &iv);
    let _ = Reflect::set(&rec, &"ct".into(), &ct);
    tx_put("local", &rec).await
}

pub async fn load() -> Result<Option<Vec<u8>>, JsValue> {
    let rec = tx_get("local").await?;
    if rec.is_undefined() || rec.is_null() {
        return Ok(None);
    }
    let k = key().await?;
    let iv = Reflect::get(&rec, &"iv".into())?;
    let ct: js_sys::ArrayBuffer = Reflect::get(&rec, &"ct".into())?.dyn_into()?;
    let params = aes();
    let _ = Reflect::set(&params, &"iv".into(), &iv);
    let pt = JsFuture::from(subtle()?.decrypt_with_object_and_buffer_source(&params, &k, &ct)?).await?;
    Ok(Some(Uint8Array::new(&pt).to_vec()))
}

/// Forgets the sealed bytes and the key that sealed them.
pub async fn clear() -> Result<(), JsValue> {
    let db = open().await?;
    let tx = db.transaction_with_str_and_mode(STORE, web_sys::IdbTransactionMode::Readwrite)?;
    let r = tx.object_store(STORE)?.clear()?;
    JsFuture::from(request(&r)).await?;
    Ok(())
}
