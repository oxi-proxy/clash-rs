use super::http::HttpClient;
use crate::{
    Error,
    common::{
        errors::{map_io_error, new_io_error},
        utils::download,
    },
};
use maxminddb::geoip2;
use std::{fs, net::IpAddr, path::Path, sync::Arc};
use tracing::{debug, info, warn};

pub static DEFAULT_COUNTRY_MMDB_DOWNLOAD_URL: &str =
    "https://github.com/Loyalsoldier/geoip/releases/latest/download/Country.mmdb";
pub static DEFAULT_ASN_MMDB_DOWNLOAD_URL: &str = "https://git.io/GeoLite2-ASN.mmdb";

pub struct Mmdb {
    reader: maxminddb::Reader<Vec<u8>>,
}

pub type MmdbLookup = Arc<dyn MmdbLookupTrait + Send + Sync>;

// mockall can't seem to mock the return value mmdb::Country<'a> with lifetime
// issue
#[derive(Debug, Clone, Default)]
pub struct MmdbLookupCountry {
    pub country_code: String,
    pub country_codes: Vec<String>,
}

fn is_iso_country_code(code: &str) -> bool {
    code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic())
}

/// Normalizes a non-empty GeoIP country code or service tag (such as
/// `"TELEGRAM"`, `"PRIVATE"`, or `"cn"`), rejecting empty values.
fn normalize_geoip_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_ascii_uppercase())
}

impl MmdbLookupCountry {
    pub fn from_codes(country_codes: Vec<String>) -> Self {
        // Prefer a two-letter ISO country code for the displayed single-value
        // `country_code` when present (e.g. `["telegram", "nl"]` -> `"NL"`),
        // falling back to the first tag (e.g. `"TELEGRAM"` or `"PRIVATE"`).
        let country_code = country_codes
            .iter()
            .find(|code| is_iso_country_code(code))
            .or_else(|| country_codes.first())
            .cloned()
            .unwrap_or_default();
        Self {
            country_code,
            country_codes,
        }
    }

    pub fn has_code(&self) -> bool {
        !self.country_code.is_empty()
            || self.country_codes.iter().any(|code| !code.is_empty())
    }

    pub fn matches(&self, target: &str) -> bool {
        if self.country_codes.is_empty() {
            !self.country_code.is_empty()
                && self.country_code.eq_ignore_ascii_case(target)
        } else {
            self.country_codes
                .iter()
                .any(|code| code.eq_ignore_ascii_case(target))
        }
    }
}

#[derive(Debug)]
pub struct MmdbLookupAsn {
    pub number: Option<u32>,
    pub asn_name: String,
}

#[cfg_attr(test, mockall::automock)]
pub trait MmdbLookupTrait {
    fn lookup_country(&self, ip: IpAddr) -> std::io::Result<MmdbLookupCountry>;
    fn lookup_asn(&self, ip: IpAddr) -> std::io::Result<MmdbLookupAsn>;
}

impl MmdbLookupTrait for Mmdb {
    fn lookup_country(&self, ip: IpAddr) -> std::io::Result<MmdbLookupCountry> {
        let value = self.reader.lookup(ip).map_err(map_io_error)?;

        // Standard GeoLite2 / Loyalsoldier Country shape:
        // `{ "country": { "iso_code": "CN" | "TELEGRAM" | "PRIVATE" } }`.
        match value.decode::<geoip2::Country>() {
            Ok(Some(country)) => {
                if let Some(code) =
                    country.country.iso_code.and_then(normalize_geoip_code)
                {
                    return Ok(MmdbLookupCountry::from_codes(vec![code]));
                }
                // A map record without a non-empty `country.iso_code` (for
                // example, a GeoLite2-ASN record) must not succeed with an
                // empty code, otherwise `Router::populate_geo_for_ip` shadows
                // `lookup_asn`.
            }
            Ok(None) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "country not found",
                ));
            }
            Err(_) => {
                // Fall through to Mihomo `Meta-geoip0` shapes.
            }
        }

        // Mihomo `geoip.metadb` (`Meta-geoip0`) stores either a single string
        // (e.g. `"cn"`, `"private"`) or a string array (e.g.
        // `["telegram", "nl"]`, `["hk", "cn"]`).
        if let Ok(Some(raw)) = value.decode::<String>()
            && let Some(code) = normalize_geoip_code(&raw)
        {
            return Ok(MmdbLookupCountry::from_codes(vec![code]));
        }

        if let Ok(Some(raw_list)) = value.decode::<Vec<String>>() {
            let codes: Vec<String> = raw_list
                .iter()
                .filter_map(|s| normalize_geoip_code(s))
                .collect();
            if !codes.is_empty() {
                return Ok(MmdbLookupCountry::from_codes(codes));
            }
        }

        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "mmdb record contains no country code",
        ))
    }

    fn lookup_asn(&self, ip: IpAddr) -> std::io::Result<MmdbLookupAsn> {
        match self
            .reader
            .lookup(ip)
            .map_err(map_io_error)?
            .decode::<geoip2::Asn>()
        {
            Err(err) => Err(new_io_error(err)),
            Ok(Some(asn)) => Ok(MmdbLookupAsn {
                number: asn.autonomous_system_number,
                asn_name: asn
                    .autonomous_system_organization
                    .unwrap_or_default()
                    .to_string(),
            }),
            Ok(None) => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "asn not found",
            )),
        }
    }
}

impl Mmdb {
    pub fn open_verified(path: &Path) -> anyhow::Result<Self> {
        let reader = maxminddb::Reader::open_readfile(path)?;
        reader.verify()?;
        Ok(Self { reader })
    }

    pub async fn new<P: AsRef<Path>>(
        path: P,
        download_url: String,
        http_client: HttpClient,
    ) -> Result<Mmdb, Error> {
        debug!("mmdb path: {}", path.as_ref().to_string_lossy());
        let reader = Self::load_mmdb(path, download_url, &http_client).await?;
        Ok(Self { reader })
    }

    async fn load_mmdb<P: AsRef<Path>>(
        path: P,
        download_url: String,
        http_client: &HttpClient,
    ) -> Result<maxminddb::Reader<Vec<u8>>, Error> {
        let mmdb_file = path.as_ref().to_path_buf();

        if !mmdb_file.exists() || download_url.contains("force=true") {
            info!("downloading mmdb from {}", download_url);
            download(&download_url, &mmdb_file, http_client)
                .await
                .map_err(|x| {
                    Error::InvalidConfig(format!("mmdb download failed: {x}"))
                })?;
        }

        match maxminddb::Reader::open_readfile(&path) {
            Ok(r) => Ok(r),
            Err(e) => {
                warn!(
                    "invalid mmdb `{}`: {}, trying to download again",
                    path.as_ref().to_string_lossy(),
                    e.to_string()
                );

                // try to download again; ignore ENOENT — another concurrent
                // caller may have already removed the file
                let _ = fs::remove_file(&mmdb_file);

                info!(
                    "mmdb {:?} corrupt, re-downloading mmdb from {download_url}",
                    mmdb_file.file_name()
                );
                download(&download_url, &mmdb_file, http_client)
                    .await
                    .map_err(|x| {
                        Error::InvalidConfig(format!("mmdb download failed: {x}"))
                    })?;
                Ok(maxminddb::Reader::open_readfile(&path).map_err(|x| {
                    Error::InvalidConfig(format!(
                        "cant open mmdb `{}`: {}",
                        path.as_ref().to_string_lossy(),
                        x
                    ))
                })?)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a one-node IPv4 MMDB by replacing the data record inside the
    /// test fixture while keeping its search tree and metadata footer intact.
    fn mmdb_with_record(data_record: &[u8]) -> Mmdb {
        let template = include_bytes!("../../tests/data/geo-update.mmdb");
        let marker = b"\xab\xcd\xefMaxMind.com";
        let meta_pos = template
            .windows(marker.len())
            .position(|w| w == marker)
            .expect("metadata marker");
        // 1 node (6 bytes) + 16-byte null separator = 22 bytes before data
        // section.
        let mut bytes = Vec::from(&template[..22]);
        bytes.extend_from_slice(data_record);
        bytes.extend_from_slice(&template[meta_pos..]);
        let reader = maxminddb::Reader::from_source(bytes).expect("valid mmdb");
        Mmdb { reader }
    }

    fn mmdb_str(s: &str) -> Vec<u8> {
        assert!(s.len() < 29);
        let mut out = vec![0x40 | (s.len() as u8)];
        out.extend_from_slice(s.as_bytes());
        out
    }

    #[test]
    fn lookup_country_supports_geolite2_and_mihomo_metadb_shapes() {
        let ip: IpAddr = "1.1.1.1".parse().unwrap();

        // 1. Standard GeoLite2 fixture (`{"country": {"iso_code": "CN"}}`).
        let geolite = Mmdb {
            reader: maxminddb::Reader::from_source(
                include_bytes!("../../tests/data/geo-update.mmdb").to_vec(),
            )
            .unwrap(),
        };
        let res = geolite.lookup_country(ip).unwrap();
        assert_eq!(res.country_code, "CN");
        assert!(res.matches("cn"));

        // 2. Mihomo metadb string record: `"cn"`.
        let metadb_str = mmdb_with_record(&mmdb_str("cn"));
        let res = metadb_str.lookup_country(ip).unwrap();
        assert_eq!(res.country_code, "CN");
        assert_eq!(res.country_codes, vec!["CN"]);
        assert!(res.matches("CN"));

        // 3. Loyalsoldier Country.mmdb non-ISO tag in `country.iso_code`:
        //    `{"country": {"iso_code": "TELEGRAM"}}`.
        let mut tag_map = vec![0xe1];
        tag_map.extend_from_slice(&mmdb_str("country"));
        tag_map.push(0xe1);
        tag_map.extend_from_slice(&mmdb_str("iso_code"));
        tag_map.extend_from_slice(&mmdb_str("TELEGRAM"));
        let loyal_tag = mmdb_with_record(&tag_map);
        let res = loyal_tag.lookup_country(ip).unwrap();
        assert_eq!(res.country_code, "TELEGRAM");
        assert_eq!(res.country_codes, vec!["TELEGRAM"]);
        assert!(res.matches("TELEGRAM"));
        assert!(res.matches("telegram"));
        assert!(!res.matches("CN"));

        // 4. Mihomo metadb single tag string: `"private"`.
        let metadb_private = mmdb_with_record(&mmdb_str("private"));
        let res = metadb_private.lookup_country(ip).unwrap();
        assert_eq!(res.country_code, "PRIVATE");
        assert!(res.matches("private"));
        assert!(res.matches("PRIVATE"));

        // 5. Mihomo metadb array with service tag before country: `["telegram",
        //    "nl"]` — keeps both for matching while preferring the two-letter
        //    country code for display.
        let mut arr_tag_first = vec![0x02, 0x04];
        arr_tag_first.extend_from_slice(&mmdb_str("telegram"));
        arr_tag_first.extend_from_slice(&mmdb_str("nl"));
        let metadb_tag = mmdb_with_record(&arr_tag_first);
        let res = metadb_tag.lookup_country(ip).unwrap();
        assert_eq!(res.country_code, "NL");
        assert_eq!(res.country_codes, vec!["TELEGRAM", "NL"]);
        assert!(res.matches("telegram"));
        assert!(res.matches("TELEGRAM"));
        assert!(res.matches("nl"));
        assert!(res.matches("NL"));

        // 6. Mihomo metadb multi-country array: `["hk", "cn"]`.
        let mut arr_multi = vec![0x02, 0x04];
        arr_multi.extend_from_slice(&mmdb_str("hk"));
        arr_multi.extend_from_slice(&mmdb_str("cn"));
        let metadb_multi = mmdb_with_record(&arr_multi);
        let res = metadb_multi.lookup_country(ip).unwrap();
        assert_eq!(res.country_code, "HK");
        assert_eq!(res.country_codes, vec!["HK", "CN"]);
        assert!(res.matches("HK"));
        assert!(res.matches("CN"));
        assert!(!res.matches("US"));
    }

    #[test]
    fn lookup_country_rejects_asn_record_without_iso_code() {
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        // Map `{ "autonomous_system_organization": "CLOUDFLARENET" }` (30-byte
        // key).
        let key = b"autonomous_system_organization";
        let mut asn_map = vec![0xe1, 0x5d, (key.len() - 29) as u8];
        asn_map.extend_from_slice(key);
        asn_map.extend_from_slice(&mmdb_str("CLOUDFLARENET"));

        let asn_db = mmdb_with_record(&asn_map);
        assert!(asn_db.lookup_country(ip).is_err());
        assert_eq!(asn_db.lookup_asn(ip).unwrap().asn_name, "CLOUDFLARENET");
    }
}
