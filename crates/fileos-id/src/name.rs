// SPDX-License-Identifier: AGPL-3.0-only

//! Domain names as other names of an identity, as the handles of AT
//! Protocol.
//!
//! A domain such as `alice.example` points to a DID with a DNS TXT record at
//! `_fileos.alice.example` with the text `did=did:fileos:…`, or with the file
//! `https://alice.example/.well-known/fileos-did`. The DID points back with
//! `fileos://alice.example` in `alsoKnownAs`. A name is good only when both
//! point to each other.
//!
//! This module has no network. It makes and reads the DNS messages and the
//! file; the host sends and gets them.

use fileos_core::Error;

/// The scheme of a name in `alsoKnownAs`.
pub const SCHEME: &str = "fileos://";

/// The first label of the DNS TXT record.
pub const TXT_LABEL: &str = "_fileos";

/// The path of the file on the web server of the domain.
pub const WELL_KNOWN: &str = "/.well-known/fileos-did";

/// The most bytes of the file that a reader takes.
pub const MAX_WELL_KNOWN: usize = 2048;

/// Checks a domain name and gives it in lowercase, with no dot at the end.
///
/// # Errors
///
/// When it is not a domain name with at least two labels.
pub fn domain(text: &str) -> Result<String, Error> {
    let name = text.trim().trim_end_matches('.').to_ascii_lowercase();
    let bad = |why: &str| Error::invalid(format!("not a domain name: {text:?}: {why}"));
    if name.len() > 253 {
        return Err(bad("too long"));
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return Err(bad("it needs a dot"));
    }
    for label in &labels {
        let ok = !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return Err(bad("a label is not letters, digits and '-'"));
        }
    }
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(bad("the last label is a number"));
    }
    Ok(name)
}

/// The `alsoKnownAs` entry of a domain.
pub fn aka(domain: &str) -> String {
    format!("{SCHEME}{domain}")
}

/// Where the TXT record of a domain is.
pub fn txt_name(domain: &str) -> String {
    format!("{TXT_LABEL}.{domain}")
}

/// The text of the TXT record that points a domain to `did`.
pub fn txt_value(did: &str) -> String {
    format!("did={did}")
}

/// The DID that the TXT records of a domain point to.
///
/// As in AT Protocol, records that do not start with `did=` do not count,
/// and when more than one does, the domain points nowhere.
pub fn did_from_txt(records: &[String]) -> Option<String> {
    let mut dids = records.iter().filter_map(|r| r.strip_prefix("did="));
    let did = dids.next()?;
    if dids.next().is_some() {
        return None;
    }
    crate::did_hash(did.trim()).ok()?;
    Some(did.trim().to_string())
}

/// The DID that the `.well-known/fileos-did` file of a domain points to.
pub fn did_from_well_known(body: &[u8]) -> Option<String> {
    if body.len() > MAX_WELL_KNOWN {
        return None;
    }
    let did = std::str::from_utf8(body).ok()?.trim();
    crate::did_hash(did).ok()?;
    Some(did.to_string())
}

/// DNS messages for one TXT question (RFC 1035), with no network.
pub mod dns {
    use fileos_core::Error;

    /// The type of a TXT record.
    const TXT: u16 = 16;

    /// A query for the TXT records of `name`, with the ID `id`.
    ///
    /// # Errors
    ///
    /// When a label of the name is too long.
    pub fn query(id: u16, name: &str) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&id.to_be_bytes());
        // A standard query; recursion desired.
        out.extend_from_slice(&[0x01, 0x00]);
        // One question; no answers, authorities or more.
        out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.trim_end_matches('.').split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(Error::invalid(format!("not a DNS name: {name:?}")));
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&TXT.to_be_bytes());
        // Class IN.
        out.extend_from_slice(&[0, 1]);
        Ok(out)
    }

    fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
        Some(u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
    }

    /// The place after a name at `at`, with or without compression.
    fn skip_name(bytes: &[u8], mut at: usize) -> Option<usize> {
        loop {
            let len = *bytes.get(at)?;
            match len {
                0 => return Some(at + 1),
                l if l & 0xc0 == 0xc0 => return Some(at + 2),
                l if l & 0xc0 == 0 => at += 1 + usize::from(l),
                _ => return None,
            }
        }
    }

    /// The texts of the TXT records in the answer to `query` (made by
    /// [`query`]). Each record is its strings put together. A name that is
    /// not there gives no records.
    ///
    /// The answer must have the ID and the question of the query. An
    /// answer that is cut short (the TC flag, because it is too long for
    /// UDP) is an error: there is no second try over TCP.
    ///
    /// # Errors
    ///
    /// When the answer is broken, is not for this query, is cut short, or
    /// is an error of the server.
    pub fn txt_answer(query: &[u8], bytes: &[u8]) -> Result<Vec<String>, Error> {
        let bad = || Error::invalid("a broken DNS answer".into());
        if query.len() < 12 || bytes.get(..2) != query.get(..2) {
            return Err(bad());
        }
        let flags = u16_at(bytes, 2).ok_or_else(bad)?;
        if flags & 0x8000 == 0 {
            return Err(bad());
        }
        if flags & 0x0200 != 0 {
            return Err(Error::unavailable("the DNS answer is cut short".into()));
        }
        match flags & 0x000f {
            0 => {}
            // NXDOMAIN: the name is not there.
            3 => return Ok(Vec::new()),
            code => {
                return Err(Error::unavailable(format!(
                    "the DNS server gave the error {code}"
                )));
            }
        }
        let answers = u16_at(bytes, 6).ok_or_else(bad)?;
        // The question comes back as it was asked (servers may change the
        // case of letters).
        let question = &query[12..];
        let asked = bytes.get(12..12 + question.len()).ok_or_else(bad)?;
        if u16_at(bytes, 4) != Some(1) || !asked.eq_ignore_ascii_case(question) {
            return Err(Error::invalid(
                "the DNS answer is not for the question asked".into(),
            ));
        }
        let mut at = 12 + question.len();
        let mut out = Vec::new();
        for _ in 0..answers {
            at = skip_name(bytes, at).ok_or_else(bad)?;
            let kind = u16_at(bytes, at).ok_or_else(bad)?;
            let length = usize::from(u16_at(bytes, at + 8).ok_or_else(bad)?);
            let start = at + 10;
            let data = bytes.get(start..start + length).ok_or_else(bad)?;
            at = start + length;
            if kind != TXT {
                continue;
            }
            let mut text = Vec::new();
            let mut i = 0;
            while i < data.len() {
                let l = usize::from(data[i]);
                text.extend_from_slice(data.get(i + 1..i + 1 + l).ok_or_else(bad)?);
                i += 1 + l;
            }
            out.push(String::from_utf8_lossy(&text).into_owned());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:fileos:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn domains() {
        assert_eq!(domain("Alice.Example.").unwrap(), "alice.example");
        domain("localhost").unwrap_err();
        domain("a..b").unwrap_err();
        domain("-a.b").unwrap_err();
        domain("1.2.3.4").unwrap_err();
        domain("a_b.example").unwrap_err();
        assert_eq!(txt_name("alice.example"), "_fileos.alice.example");
        assert_eq!(aka("alice.example"), "fileos://alice.example");
    }

    #[test]
    fn records_and_files() {
        assert_eq!(
            did_from_txt(&["v=spf1".into(), txt_value(DID)]),
            Some(DID.to_string())
        );
        // Two DIDs point nowhere; so does a DID that is not did:fileos.
        assert_eq!(did_from_txt(&[txt_value(DID), txt_value(DID)]), None);
        assert_eq!(did_from_txt(&["did=did:plc:abc".into()]), None);
        assert_eq!(
            did_from_well_known(format!("{DID}\n").as_bytes()),
            Some(DID.to_string())
        );
        assert_eq!(did_from_well_known(b"<html>"), None);
    }

    #[test]
    fn dns_messages() {
        let q = dns::query(0x1234, "_fileos.alice.example").unwrap();
        // An answer: the header, the question again, and one TXT record in
        // two strings, with a pointer to the name in the question.
        let mut a = q.clone();
        a[2] = 0x81;
        a[3] = 0x80;
        a[7] = 1;
        a.extend_from_slice(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60]);
        let (one, two) = ("did=did:fileos:", "abc");
        a.extend_from_slice(&((2 + one.len() + two.len()) as u16).to_be_bytes());
        a.push(one.len() as u8);
        a.extend_from_slice(one.as_bytes());
        a.push(two.len() as u8);
        a.extend_from_slice(two.as_bytes());
        assert_eq!(dns::txt_answer(&q, &a).unwrap(), ["did=did:fileos:abc"]);
        let other = dns::query(0x9999, "_fileos.alice.example").unwrap();
        dns::txt_answer(&other, &a).unwrap_err();
        dns::txt_answer(&q, &a[..a.len() - 2]).unwrap_err();
        // An answer to another question, with the same ID.
        let mallory = dns::query(0x1234, "_fileos.mallory.example").unwrap();
        let err = dns::txt_answer(&mallory, &a).unwrap_err();
        assert!(err.to_string().contains("not for the question"), "{err}");
        // The case of letters may change.
        let mut upper = a.clone();
        upper[14] = b'F';
        assert_eq!(dns::txt_answer(&q, &upper).unwrap().len(), 1);
        // An answer that is cut short.
        let mut cut = a.clone();
        cut[2] |= 0x02;
        dns::txt_answer(&q, &cut).unwrap_err();
        // NXDOMAIN.
        let mut none = q.clone();
        none[2] = 0x81;
        none[3] = 0x83;
        assert_eq!(dns::txt_answer(&q, &none).unwrap(), Vec::<String>::new());
    }
}
