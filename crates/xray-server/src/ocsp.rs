#![forbid(unsafe_code)]

//! `ocspStapling`, as Xray-core's `common/ocsp`: the response the leaf's OCSP
//! server returns is stapled as it is.

use std::time::Duration;

use rustls::pki_types::CertificateDer;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};

const OCSP_OID: &str = "1.3.6.1.5.5.7.48.1";
const CA_ISSUERS_OID: &str = "1.3.6.1.5.5.7.48.2";
const MAX_BODY: usize = 1 << 20;
const TIMEOUT: Duration = Duration::from_secs(30);

fn access_url(cert: &X509Certificate<'_>, method: &str) -> Option<String> {
    cert.extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::AuthorityInfoAccess(aia) => aia.accessdescs.iter().find_map(|desc| {
                match (
                    &desc.access_location,
                    desc.access_method.to_id_string() == method,
                ) {
                    (GeneralName::URI(uri), true) => Some(uri.to_string()),
                    _ => None,
                }
            }),
            _ => None,
        })
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

/// Go's `ocsp.CreateRequest` with the default SHA-1 CertID and no nonce.
fn request(leaf: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> Vec<u8> {
    // AlgorithmIdentifier { sha1, NULL }
    let sha1_alg = der(
        0x30,
        &[
            &der(0x06, &[0x2b, 0x0e, 0x03, 0x02, 0x1a])[..],
            &[0x05, 0x00],
        ]
        .concat(),
    );
    let name_hash = Sha1::digest(issuer.tbs_certificate.subject.as_raw());
    let key_hash = Sha1::digest(&issuer.public_key().subject_public_key.data);
    let cert_id = der(
        0x30,
        &[
            sha1_alg,
            der(0x04, &name_hash),
            der(0x04, &key_hash),
            der(0x02, leaf.raw_serial()),
        ]
        .concat(),
    );
    let request_list = der(0x30, &der(0x30, &cert_id));
    der(0x30, &der(0x30, &request_list))
}

/// One plain HTTP exchange, read to the end of the body.
async fn http(url: &str, post: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported URL scheme: {url}"))?;
    if rest.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(format!("invalid URL: {url:?}"));
    }
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let path = if path.is_empty() { "/" } else { path };
    let addr = if authority
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        && !authority.ends_with(']')
    {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    let exchange = async {
        let mut stream = tokio::net::TcpStream::connect(&addr)
            .await
            .map_err(|e| e.to_string())?;
        let mut head = match post {
            Some(body) => format!(
                "POST {path} HTTP/1.0\r\nHost: {authority}\r\nContent-Type: application/ocsp-request\r\nContent-Length: {}\r\n\r\n",
                body.len()
            ),
            None => format!("GET {path} HTTP/1.0\r\nHost: {authority}\r\n\r\n"),
        }
        .into_bytes();
        head.extend_from_slice(post.unwrap_or_default());
        stream.write_all(&head).await.map_err(|e| e.to_string())?;
        let limit = MAX_BODY as u64 + 16 * 1024;
        let mut response = Vec::new();
        (&mut stream)
            .take(limit + 1)
            .read_to_end(&mut response)
            .await
            .map_err(|e| e.to_string())?;
        if response.len() as u64 > limit {
            return Err(format!("{url}: response is too large"));
        }
        let split = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("malformed HTTP response")?;
        // Unlike Go, an error page is not stapled: clients would reject it.
        let status = response[..split].split(|b| *b == b' ').nth(1);
        if status != Some(b"200".as_slice()) {
            return Err(format!("{url}: HTTP status is not 200"));
        }
        Ok::<_, String>(response[split + 4..].to_vec())
    };
    tokio::time::timeout(TIMEOUT, exchange)
        .await
        .map_err(|_| format!("{url}: timed out"))?
}

pub async fn fetch(chain: &[CertificateDer<'static>]) -> Result<Vec<u8>, String> {
    let leaf_der = chain.first().ok_or("no certificate")?;
    let (_, leaf) = X509Certificate::from_der(leaf_der).map_err(|e| e.to_string())?;
    let server = access_url(&leaf, OCSP_OID).ok_or("no OCSP server specified in cert")?;
    let fetched_issuer;
    let issuer_der: &[u8] = match chain.get(1) {
        Some(issuer) => issuer,
        None => {
            let url = access_url(&leaf, CA_ISSUERS_OID).ok_or("no issuing certificate URL")?;
            fetched_issuer = http(&url, None).await?;
            &fetched_issuer
        }
    };
    let (_, issuer) = X509Certificate::from_der(issuer_der).map_err(|e| e.to_string())?;
    let resp = http(&server, Some(&request(&leaf, &issuer))).await?;
    validate_ocsp_response_status(&resp)?;
    Ok(resp)
}

/// Validates RFC 6960 `OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED, ... }`
/// so non-successful responses (`malformedRequest`, `tryLater`, `unauthorized`) are not stapled.
fn validate_ocsp_response_status(der_bytes: &[u8]) -> Result<(), String> {
    if der_bytes.len() < 5 || der_bytes[0] != 0x30 {
        return Err("OCSP response is not a DER SEQUENCE".into());
    }
    let len_byte = der_bytes[1];
    let inner_offset = if len_byte & 0x80 == 0 {
        2
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || 2 + count > der_bytes.len() {
            return Err("OCSP response has invalid DER length".into());
        }
        2 + count
    };
    let status = der_bytes.get(inner_offset..inner_offset + 3);
    match status {
        Some([0x0a, 0x01, 0x00]) => Ok(()),
        Some([0x0a, 0x01, code]) => Err(format!("OCSP responder returned status {code}")),
        _ => Err("OCSP response missing responseStatus".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_carries_the_sha1_cert_id() {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let mut params = rcgen::CertificateParams::new(vec!["example.com".into()]).unwrap();
        params.serial_number = Some(vec![0x01, 0x02, 0x03].into());
        let leaf = params
            .signed_by(&rcgen::KeyPair::generate().unwrap(), &issuer)
            .unwrap();
        let (_, leaf) = X509Certificate::from_der(leaf.der()).unwrap();
        let (_, ca) = X509Certificate::from_der(ca.der()).unwrap();
        let req = request(&leaf, &ca);
        let name_hash = Sha1::digest(ca.tbs_certificate.subject.as_raw());
        assert!(req.windows(20).any(|w| w == name_hash.as_slice()));
        assert!(req.ends_with(&[0x02, 0x03, 0x01, 0x02, 0x03]));
        assert_eq!(req[0], 0x30);
        assert_eq!(req[1] as usize, req.len() - 2);
    }

    #[test]
    fn validates_ocsp_response_status() {
        assert!(validate_ocsp_response_status(&[0x30, 0x03, 0x0a, 0x01, 0x00]).is_ok());
        assert!(validate_ocsp_response_status(&[0x30, 0x81, 0x03, 0x0a, 0x01, 0x00]).is_ok());
        assert!(validate_ocsp_response_status(&[0x30, 0x03, 0x0a, 0x01, 0x03]).is_err());
        assert!(validate_ocsp_response_status(b"not der").is_err());
    }
}
