// Measurement tool for scripts/measure_footprint.sh — NOT part of iWarden.
// A representative set of the Rust crypto crates a Bitwarden-style SDK pulls
// in for the same primitives iWarden implements, so the compiled footprint
// can be compared against WardenCrypto. Each crate is reached through an
// exported symbol so release LTO retains the code.
use aes::Aes256;
use cbc::Decryptor;
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use pbkdf2::pbkdf2_hmac;
use hkdf::Hkdf;
use argon2::{Argon2, Algorithm, Version, Params};
use rsa::{RsaPrivateKey, Oaep, pkcs8::DecodePrivateKey};

#[no_mangle]
pub extern "C" fn dep_aescbc(key: *const u8, iv: *const u8, ct: *mut u8, len: usize) -> i32 {
    let k = unsafe { std::slice::from_raw_parts(key, 32) };
    let i = unsafe { std::slice::from_raw_parts(iv, 16) };
    let buf = unsafe { std::slice::from_raw_parts_mut(ct, len) };
    match Decryptor::<Aes256>::new(k.into(), i.into()).decrypt_padded_mut::<Pkcs7>(buf) {
        Ok(p) => p.len() as i32,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn dep_hmac(key: *const u8, msg: *const u8, len: usize, out: *mut u8) {
    let k = unsafe { std::slice::from_raw_parts(key, 32) };
    let m = unsafe { std::slice::from_raw_parts(msg, len) };
    let mut mac = <Hmac<Sha256>>::new_from_slice(k).unwrap();
    mac.update(m);
    let r = mac.finalize().into_bytes();
    unsafe { std::ptr::copy_nonoverlapping(r.as_ptr(), out, 32) };
}

#[no_mangle]
pub extern "C" fn dep_pbkdf2(pw: *const u8, pwlen: usize, salt: *const u8, slen: usize, iters: u32, out: *mut u8) {
    let p = unsafe { std::slice::from_raw_parts(pw, pwlen) };
    let s = unsafe { std::slice::from_raw_parts(salt, slen) };
    let mut o = [0u8; 32];
    pbkdf2_hmac::<Sha256>(p, s, iters, &mut o);
    unsafe { std::ptr::copy_nonoverlapping(o.as_ptr(), out, 32) };
}

#[no_mangle]
pub extern "C" fn dep_hkdf(ikm: *const u8, len: usize, out: *mut u8) {
    let k = unsafe { std::slice::from_raw_parts(ikm, len) };
    let hk = Hkdf::<Sha256>::new(None, k);
    let mut o = [0u8; 32];
    hk.expand(b"enc", &mut o).unwrap();
    unsafe { std::ptr::copy_nonoverlapping(o.as_ptr(), out, 32) };
}

#[no_mangle]
pub extern "C" fn dep_argon2(pw: *const u8, pwlen: usize, salt: *const u8, slen: usize, out: *mut u8) -> i32 {
    let p = unsafe { std::slice::from_raw_parts(pw, pwlen) };
    let s = unsafe { std::slice::from_raw_parts(salt, slen) };
    let params = Params::new(65536, 3, 4, Some(32)).unwrap();
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut o = [0u8; 32];
    match a.hash_password_into(p, s, &mut o) {
        Ok(_) => { unsafe { std::ptr::copy_nonoverlapping(o.as_ptr(), out, 32) }; 0 }
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn dep_rsa(der: *const u8, len: usize, ct: *const u8, ctlen: usize, out: *mut u8) -> i32 {
    let d = unsafe { std::slice::from_raw_parts(der, len) };
    let c = unsafe { std::slice::from_raw_parts(ct, ctlen) };
    let key = match RsaPrivateKey::from_pkcs8_der(d) { Ok(k) => k, Err(_) => return -1 };
    match key.decrypt(Oaep::new::<Sha256>(), c) {
        Ok(p) => { let n = p.len().min(64); unsafe { std::ptr::copy_nonoverlapping(p.as_ptr(), out, n) }; n as i32 }
        Err(_) => -1,
    }
}
