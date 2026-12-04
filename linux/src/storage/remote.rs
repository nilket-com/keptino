use super::{profiles, secret::SecretMemory};
use base64ct::{Base64, Encoding};
use libkeptino::s3;
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode};
use std::{
	fs, io,
	path::Path,
	process::Command,
	sync::Arc,
	time::{Duration, SystemTime},
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, String>;
const BAD_CREDENTIAL: &str = "Invalid storage credential. Run setup with --configure-storage.";
/// A Backblaze credential from before ADR 0085, made for the native API,
/// which sends the application key itself with every authorization.
const BACKBLAZE_NATIVE: &str =
	"Backblaze B2 now uses its S3-compatible API. Run setup with --configure-storage backblaze.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Provider {
	Backblaze,
	Aws,
	Gcs,
	R2,
	/// Any S3-compatible store at an endpoint the user names.
	S3,
}

impl Provider {
	fn parse(name: &str) -> Option<Self> {
		match name {
			"backblaze" => Some(Self::Backblaze),
			"aws" => Some(Self::Aws),
			"gcs" => Some(Self::Gcs),
			"r2" => Some(Self::R2),
			"s3" => Some(Self::S3),
			_ => None,
		}
	}

	/// What the screens call this provider.
	fn label(self) -> &'static str {
		profiles::provider_label(self.name()).unwrap_or(self.name())
	}

	pub(super) fn name(self) -> &'static str {
		match self {
			Self::Backblaze => "backblaze",
			Self::Aws => "aws",
			Self::Gcs => "gcs",
			Self::R2 => "r2",
			Self::S3 => "s3",
		}
	}

	async fn request(
		self,
		credentials: &[u8],
		db_name: &str,
		body: Option<String>,
		precondition: Precondition<'_>,
	) -> Result<Response> {
		// Plaintext is refused, except that a debug build may talk to a store
		// on the loopback address, as `libkeptino::s3::validate_endpoint` allows
		// for the RustFS check; a release build never does.
		let loopback_http = cfg!(debug_assertions)
			&& self == Self::S3
			&& std::str::from_utf8(credentials)
				.ok()
				.and_then(|c| c.split('\0').next())
				.is_some_and(|e| {
					e.starts_with("http://127.0.0.1") || e.starts_with("http://localhost")
				});
		let client = Client::builder()
			.https_only(!loopback_http)
			.redirect(reqwest::redirect::Policy::none())
			.timeout(Duration::from_secs(30))
			.build()
			.map_err(|_| "Cannot initialize the storage connection.")?;
		self.build(&client, credentials, db_name, body, precondition)?
			.send()
			.await
			.map_err(|_| format!("Could not reach {} storage.", self.label()))
	}

	/// The signed request for the vault object. Every provider signs with
	/// SigV4, so the secret never leaves this machine (ADR 0085).
	fn build(
		self,
		client: &Client,
		credentials: &[u8],
		db_name: &str,
		body: Option<String>,
		precondition: Precondition<'_>,
	) -> Result<RequestBuilder> {
		let fields: Vec<_> = std::str::from_utf8(credentials)
			.map_err(|_| BAD_CREDENTIAL)?
			.split('\0')
			.collect();
		let key = format!("{db_name}.keptino");
		match fields.as_slice() {
			[_, _, _] if self == Self::Backblaze => Err(BACKBLAZE_NATIVE.into()),
			[bucket, location, id, secret]
				if matches!(self, Self::Backblaze | Self::Aws | Self::Gcs | Self::R2) =>
			{
				let (endpoint, region) = self.endpoint(location)?;
				let endpoint = s3::validate_endpoint(&endpoint).map_err(|_| BAD_CREDENTIAL)?;
				s3_request(
					client,
					&endpoint,
					bucket,
					&key,
					region,
					id,
					secret,
					body,
					precondition,
				)
			}
			[..] if self == Self::S3 => {
				let (endpoint, bucket, region, id, secret) = s3_fields(&fields)?;
				s3_request(
					client,
					&endpoint,
					bucket,
					&key,
					region,
					id,
					secret,
					body,
					precondition,
				)
			}
			_ => Err(BAD_CREDENTIAL.into()),
		}
	}

	fn endpoint(self, location: &str) -> Result<(String, &str)> {
		if location.is_empty()
			|| !location
				.bytes()
				.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
		{
			return Err(BAD_CREDENTIAL.into());
		}
		match self {
			Self::Backblaze => Ok((format!("https://s3.{location}.backblazeb2.com"), location)),
			Self::Aws => {
				let domain = if location.starts_with("cn-") {
					"amazonaws.com.cn"
				} else {
					"amazonaws.com"
				};
				Ok((format!("https://s3.{location}.{domain}"), location))
			}
			Self::Gcs => Ok(("https://storage.googleapis.com".into(), location)),
			Self::R2 if location.len() == 32 && location.bytes().all(|b| b.is_ascii_hexdigit()) => {
				Ok((
					format!("https://{location}.r2.cloudflarestorage.com"),
					"auto",
				))
			}
			_ => Err(BAD_CREDENTIAL.into()),
		}
	}

	async fn download(self, credentials: &[u8], db_name: &str) -> Result<Fetched> {
		let resp = self
			.request(credentials, db_name, None, Precondition::None)
			.await?;
		let status = resp.status();
		let etag = resp
			.headers()
			.get(reqwest::header::ETAG)
			.and_then(|v| v.to_str().ok())
			.map(str::to_owned);
		if status == StatusCode::NOT_FOUND {
			let bytes = bounded_body(resp, "storage response").await?;
			if s3::is_missing_key(&bytes) {
				return Ok(Fetched {
					bytes: None,
					etag: None,
					conditional: self.conditional(),
				});
			}
		} else if status == StatusCode::OK {
			let body = bounded_body(resp, "vault download").await?;
			let text = std::str::from_utf8(&body).map_err(|_| "Invalid remote vault encoding.")?;
			let data = Base64::decode_vec(text).map_err(|_| "Invalid remote vault encoding.")?;
			return Ok(Fetched {
				bytes: Some(data),
				etag,
				conditional: self.conditional(),
			});
		}
		Err(format!(
			"{} download failed (HTTP {}).",
			self.label(),
			status.as_u16()
		))
	}

	/// Whether the store honors `If-Match` and `If-None-Match` on an upload.
	/// Backblaze's S3 API refuses `If-None-Match` on `PUT`, so its saves stay
	/// unconditional, as they were on its native API (ADR 0018, ADR 0085).
	fn conditional(self) -> bool {
		self != Self::Backblaze
	}
}

/// Hash of a profile's encrypted credential file as written by setup.
fn credential_file_hash(dir: &Path, profile: &str) -> Result<blake3::Hash> {
	let encrypted = fs::read(dir.join(profiles::credential_file(profile))).map_err(|err| {
		if err.kind() == io::ErrorKind::NotFound {
			format!("The {profile} profile is not set up. Run setup with --configure-storage {profile} or --add-profile.")
		} else {
			format!("Cannot read the {profile} credential file.")
		}
	})?;
	Ok(blake3::hash(&encrypted))
}

/// A profile's provider and credential fields. A built-in profile's
/// credential holds the fields alone; an added one's starts with its
/// provider's name and a NUL, authenticated with the rest (ADR 0088).
fn profile_credential(dir: &Path, profile: &str) -> Result<(Provider, Zeroizing<Vec<u8>>)> {
	if !profiles::valid_name(profile) {
		return Err(BAD_CREDENTIAL.into());
	}
	let name = profiles::credential_name(profile);
	let output = Command::new(super::SYSTEMD_CREDS)
		.args(["decrypt", "--user", &format!("--name={name}")])
		.arg(dir.join(profiles::credential_file(profile)))
		.arg("-")
		.output()
		.map_err(|_| "Cannot run systemd-creds.")?;
	let plain = Zeroizing::new(output.stdout);
	if !output.status.success() {
		return Err(format!("Cannot decrypt {profile} credentials."));
	}
	if let Some(provider) = Provider::parse(profile) {
		return Ok((provider, plain));
	}
	split_provider(&plain)
}

/// The provider named at the start of an added profile's credential, and
/// the fields after it.
fn split_provider(plain: &[u8]) -> Result<(Provider, Zeroizing<Vec<u8>>)> {
	let split = plain.iter().position(|b| *b == 0).ok_or(BAD_CREDENTIAL)?;
	let provider = std::str::from_utf8(&plain[..split])
		.ok()
		.and_then(Provider::parse)
		.ok_or(BAD_CREDENTIAL)?;
	Ok((provider, Zeroizing::new(plain[split + 1..].to_vec())))
}

/// Why an upload did not land.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum UploadError {
	/// The store refused the precondition: the object is not what was
	/// fetched.
	Changed,
	Failed(String),
}

/// What a fetch of the remote object came back with: the vault bytes, if
/// any, and the entity tag a later upload may condition on.
#[derive(Clone)]
pub(super) struct Fetched {
	pub bytes: Option<Vec<u8>>,
	pub etag: Option<String>,
	/// Whether the store honors preconditions, so a replacement must be
	/// conditioned on a strong entity tag from the very fetch that was
	/// compared.
	pub conditional: bool,
}

impl Fetched {
	/// The precondition a save over this fetch uses. An S3 object that came
	/// without a strong, quoted entity tag is not replaced at all: the save
	/// stays local rather than racing an unconditional write.
	pub fn precondition(&self) -> Result<Precondition<'_>> {
		match (&self.bytes, &self.etag, self.conditional) {
			(_, _, false) => Ok(Precondition::None),
			(None, _, true) => Ok(Precondition::Absent),
			(Some(_), Some(etag), true) if is_strong_etag(etag) => Ok(Precondition::Matches(etag)),
			(Some(_), _, true) => Err(
				"The store returned no usable entity tag for the vault object. Saved locally only; unlock again to retry."
					.into(),
			),
		}
	}
}

/// A strong entity tag: quoted, not weak (`W/`), not a wildcard, printable.
fn is_strong_etag(etag: &str) -> bool {
	etag.len() >= 3
		&& etag.starts_with('"')
		&& etag.ends_with('"')
		&& etag != "\"*\""
		&& etag[1..etag.len() - 1]
			.bytes()
			.all(|b| b.is_ascii_graphic() && b != b'"')
}

/// What an upload insists on at the store: the object as fetched, or its
/// absence. A store that ignores the header behaves as before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Precondition<'a> {
	None,
	/// `If-Match`: the object still has this entity tag.
	Matches(&'a str),
	/// `If-None-Match: *`: no object exists.
	Absent,
}

/// Vault objects are kilobytes to a few megabytes. This process cannot swap,
/// so a response is read in chunks and abandoned once it exceeds this bound
/// rather than trusting a Content-Length the server may omit.
const MAX_REMOTE_BYTES: usize = 64 << 20;

async fn bounded_body(mut resp: Response, what: &str) -> Result<Vec<u8>> {
	let too_large = || format!("The {what} exceeds {} MiB.", MAX_REMOTE_BYTES >> 20);
	if resp
		.content_length()
		.is_some_and(|len| len > MAX_REMOTE_BYTES as u64)
	{
		return Err(too_large());
	}
	let mut body = Vec::new();
	while let Some(chunk) = resp
		.chunk()
		.await
		.map_err(|_| format!("Incomplete {what}."))?
	{
		if body.len().saturating_add(chunk.len()) > MAX_REMOTE_BYTES {
			return Err(too_large());
		}
		body.extend_from_slice(&chunk);
	}
	Ok(body)
}

/// The storage session opened with this vault. The API credential is
/// decrypted once at unlock and kept in secret memory, so a save spawns no
/// helper and passes no plaintext through a pipe. The encrypted file is
/// hashed instead, so setup changing the configuration mid-session is still
/// noticed and forces a fresh unlock.
#[derive(Clone)]
pub(super) struct Remote {
	profile: String,
	provider: Provider,
	credential: Arc<SecretMemory>,
	credential_file: blake3::Hash,
}

impl Remote {
	/// Decrypts a profile's credential into secret memory for the session.
	pub(super) fn connect(dir: &Path, profile: &str) -> Result<Self> {
		let credential_file = credential_file_hash(dir, profile)?;
		let (provider, credentials) = profile_credential(dir, profile)?;
		let credential = SecretMemory::new(credentials.len().max(1))
			.and_then(|memory| memory.write(0, &credentials).map(|()| memory))
			.map_err(|_| "Cannot hold the storage credential in secret memory.")?;
		Ok(Self {
			profile: profile.to_owned(),
			provider,
			credential: Arc::new(credential),
			credential_file,
		})
	}

	pub(super) fn provider(&self) -> Provider {
		self.provider
	}

	pub(super) fn is_current(&self, dir: &Path) -> bool {
		credential_file_hash(dir, &self.profile).is_ok_and(|hash| hash == self.credential_file)
	}

	/// The session credential, after checking that setup has not replaced
	/// the profile's credential file since unlock.
	fn session_credentials(&self, dir: &Path) -> Result<Zeroizing<Vec<u8>>> {
		if credential_file_hash(dir, &self.profile)? != self.credential_file {
			return Err(format!(
				"The {} credential changed. Unlock again before syncing with it.",
				self.profile
			));
		}
		// A short-lived copy: the mapping's lock must not be held across a request.
		let mapped = self
			.credential
			.read()
			.map_err(|_| "Cannot read the storage credential from secret memory.")?;
		Ok(Zeroizing::new(mapped.to_vec()))
	}

	/// The current remote object, re-read with the configuration this vault
	/// was opened with, so a save can see what it is about to replace.
	pub(super) async fn fetch(&self, dir: &Path, db_name: &str) -> Result<Fetched> {
		let credentials = self.session_credentials(dir)?;
		self.provider.download(&credentials, db_name).await
	}

	/// Uploads over the object the save fetched, and no other: a store that
	/// honors the precondition answers 412 when the object changed meanwhile.
	pub(super) async fn upload(
		&self,
		dir: &Path,
		db_name: &str,
		bytes: &[u8],
		precondition: Precondition<'_>,
	) -> std::result::Result<(), UploadError> {
		let credentials = self.session_credentials(dir).map_err(UploadError::Failed)?;
		let response = self
			.provider
			.request(
				&credentials,
				db_name,
				Some(Base64::encode_string(bytes)),
				precondition,
			)
			.await
			.map_err(UploadError::Failed)?;
		// 412 is the precondition failing; S3 may answer 409 to a conditional
		// write that lost a race, or 404 to If-Match on an object deleted
		// meanwhile. Each means the object is not what was fetched.
		if precondition != Precondition::None
			&& matches!(
				response.status(),
				StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT | StatusCode::NOT_FOUND
			) {
			return Err(UploadError::Changed);
		}
		if !response.status().is_success() {
			return Err(UploadError::Failed(format!(
				"{} upload failed (HTTP {}).",
				self.provider.label(),
				response.status().as_u16()
			)));
		}
		Ok(())
	}
}

/// The five fields of an `s3` credential, each checked as the request will
/// use it: endpoint, bucket, region, access key id, secret.
fn s3_fields<'a>(fields: &[&'a str]) -> Result<(s3::Endpoint, &'a str, &'a str, &'a str, &'a str)> {
	let [endpoint, bucket, region, id, secret] = fields else {
		return Err(BAD_CREDENTIAL.into());
	};
	let endpoint = s3::validate_endpoint(endpoint).map_err(|_| BAD_CREDENTIAL)?;
	s3::validate_bucket(bucket).map_err(|_| BAD_CREDENTIAL)?;
	if region.is_empty() || id.is_empty() || secret.is_empty() {
		return Err(BAD_CREDENTIAL.into());
	}
	Ok((endpoint, bucket, region, id, secret))
}

#[allow(clippy::too_many_arguments)]
fn s3_request(
	client: &Client,
	endpoint: &s3::Endpoint,
	bucket: &str,
	key: &str,
	region: &str,
	id: &str,
	secret: &str,
	body: Option<String>,
	precondition: Precondition<'_>,
) -> Result<RequestBuilder> {
	let method = if body.is_some() {
		s3::Method::Put
	} else {
		s3::Method::Get
	};
	let now = SystemTime::now()
		.duration_since(SystemTime::UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or_default();
	let payload = body.as_deref().unwrap_or_default().as_bytes();
	let signed = s3::sign(
		method, endpoint, bucket, key, region, id, secret, payload, now,
	)
	.map_err(|_| BAD_CREDENTIAL)?;
	let mut req = client
		.request(
			if body.is_some() {
				Method::PUT
			} else {
				Method::GET
			},
			&signed.url,
		)
		.header("host", &signed.host)
		.header("x-amz-date", &signed.amz_date)
		.header("x-amz-content-sha256", &signed.content_sha256)
		.header("authorization", &signed.authorization);
	match precondition {
		Precondition::None => {}
		Precondition::Matches(etag) => req = req.header("if-match", etag),
		Precondition::Absent => req = req.header("if-none-match", "*"),
	}
	if let Some(body) = body {
		req = req.body(body);
	}
	Ok(req)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn signs_the_transmitted_path_and_body() {
		let client = Client::new();
		let endpoint = s3::validate_endpoint("https://s3.us-east-1.amazonaws.com").unwrap();
		for (body, precondition) in [
			(None, Precondition::None),
			(Some("ZmFrZQ=="), Precondition::Matches("\"abc\"")),
			(Some("ZmFrZQ=="), Precondition::Absent),
		] {
			let req = s3_request(
				&client,
				&endpoint,
				"vaults",
				"Team + 100% 🔑.digisafe",
				"us-east-1",
				"test-id",
				"test-secret",
				body.map(String::from),
				precondition,
			)
			.unwrap()
			.build()
			.unwrap();
			assert_eq!(
				req.url().path(),
				"/vaults/Team%20%2B%20100%25%20%F0%9F%94%91.digisafe"
			);
			assert_eq!(
				req.body().and_then(reqwest::Body::as_bytes),
				body.map(str::as_bytes)
			);
			let headers = req.headers();
			assert_eq!(headers["host"], "s3.us-east-1.amazonaws.com");
			assert!(
				headers["authorization"]
					.to_str()
					.unwrap()
					.starts_with("AWS4-HMAC-SHA256 Credential=test-id/")
			);
			assert_eq!(
				headers.get("if-match").map(|v| v.to_str().unwrap()),
				match precondition {
					Precondition::Matches(tag) => Some(tag),
					_ => None,
				}
			);
			assert_eq!(
				headers.get("if-none-match").map(|v| v.to_str().unwrap()),
				matches!(precondition, Precondition::Absent).then_some("*")
			);
		}
	}

	#[test]
	fn the_s3_credential_needs_all_five_fields_checked() {
		let parse = |credential: &str| {
			let fields: Vec<&str> = credential.split('\0').collect();
			s3_fields(&fields).map(|(endpoint, bucket, region, id, _)| {
				(
					endpoint.host().to_owned(),
					bucket.to_owned(),
					region.to_owned(),
					id.to_owned(),
				)
			})
		};
		assert_eq!(
			parse("https://strix:9000/\0keptino\0us-east-1\0id\0secret").unwrap(),
			(
				"strix:9000".to_string(),
				"keptino".into(),
				"us-east-1".into(),
				"id".into()
			)
		);
		for bad in [
			"https://host\0bucket\0us-east-1\0id",
			"ftp://host\0bucket\0us-east-1\0id\0secret",
			"https://host/x\0bucket\0us-east-1\0id\0secret",
			"https://host\0Bucket\0us-east-1\0id\0secret",
			"https://host\0bucket\0\0id\0secret",
			"https://host\0bucket\0us-east-1\0\0secret",
		] {
			assert_eq!(parse(bad).err().as_deref(), Some(BAD_CREDENTIAL), "{bad}");
		}
	}

	#[test]
	fn an_s3_object_is_replaced_only_under_a_strong_entity_tag() {
		let fetched = |bytes: Option<Vec<u8>>, etag: Option<&str>, conditional: bool| Fetched {
			bytes,
			etag: etag.map(str::to_owned),
			conditional,
		};
		assert_eq!(
			fetched(None, None, true).precondition().unwrap(),
			Precondition::Absent
		);
		assert_eq!(
			fetched(Some(vec![1]), Some("\"abc123\""), true)
				.precondition()
				.unwrap(),
			Precondition::Matches("\"abc123\"")
		);
		for unusable in [
			None,
			Some(""),
			Some("abc"),
			Some("W/\"abc\""),
			Some("\"*\""),
			Some("\"\""),
		] {
			let err = fetched(Some(vec![1]), unusable, true)
				.precondition()
				.unwrap_err();
			assert!(err.contains("no usable entity tag"), "{unusable:?}: {err}");
		}
		// Backblaze refuses preconditions; nothing is required (ADR 0085).
		assert!(!Provider::Backblaze.conditional());
		assert_eq!(
			fetched(Some(vec![1]), None, false).precondition().unwrap(),
			Precondition::None
		);
	}

	#[test]
	fn only_a_missing_object_can_start_a_vault() {
		assert!(s3::is_missing_key(b"<Error><Code>NoSuchKey</Code></Error>"));
		assert!(!s3::is_missing_key(
			b"<Error><Code>NoSuchBucket</Code></Error>"
		));
		assert!(!s3::is_missing_key(
			b"<Error><Code>AccessDenied</Code></Error>"
		));
		assert!(!s3::is_missing_key(b""));
		// The native API's answer means nothing on the S3 API.
		assert!(!s3::is_missing_key(br#"{"code":"not_found"}"#));
	}

	const B2: &[u8] = b"vaults\0us-west-004\0b2keyid\0b2appkey";

	#[test]
	fn backblaze_signs_with_sigv4_and_never_sends_its_key() {
		let client = Client::new();
		for (body, precondition) in [
			(None, Precondition::None),
			(Some("ZmFrZQ=="), Precondition::None),
		] {
			let req = Provider::Backblaze
				.build(
					&client,
					B2,
					"Team vault",
					body.map(String::from),
					precondition,
				)
				.unwrap()
				.build()
				.unwrap();
			assert_eq!(req.url().scheme(), "https");
			assert_eq!(req.url().host_str(), Some("s3.us-west-004.backblazeb2.com"));
			assert_eq!(req.url().path(), "/vaults/Team%20vault.keptino");
			assert_eq!(
				req.method(),
				if body.is_some() {
					Method::PUT
				} else {
					Method::GET
				}
			);
			let headers = req.headers();
			assert_eq!(headers["host"], "s3.us-west-004.backblazeb2.com");
			let auth = headers["authorization"].to_str().unwrap();
			assert!(
				auth.starts_with("AWS4-HMAC-SHA256 Credential=b2keyid/"),
				"{auth}"
			);
			assert!(auth.contains("/us-west-004/s3/aws4_request"), "{auth}");
			assert!(!auth.contains("b2appkey"));
			for (name, value) in headers {
				let value = value.to_str().unwrap_or_default();
				assert!(!value.contains("b2appkey"), "{name}");
				assert!(!value.starts_with("Basic "), "{name}");
			}
			assert!(headers.get("if-match").is_none());
			assert!(headers.get("if-none-match").is_none());
		}
	}

	#[test]
	fn a_native_backblaze_credential_is_refused_before_any_request() {
		let client = Client::new();
		let err = Provider::Backblaze
			.build(
				&client,
				b"keptino-key\0b2keyid\0b2appkey",
				"vault",
				None,
				Precondition::None,
			)
			.err()
			.unwrap();
		assert_eq!(err, BACKBLAZE_NATIVE);
	}

	#[test]
	fn an_added_profile_names_its_provider_before_its_fields() {
		let (provider, fields) =
			split_provider(b"backblaze\0vaults\0us-west-002\0id\0key").unwrap();
		assert_eq!(provider, Provider::Backblaze);
		assert_eq!(fields.as_slice(), b"vaults\0us-west-002\0id\0key");
		let (provider, _) = split_provider(b"s3\0https://h\0b\0r\0i\0k").unwrap();
		assert_eq!(provider, Provider::S3);
		for plain in [&b"ftp\0vaults\0r\0i\0k"[..], b"vaults", b"", b"\0vaults"] {
			assert_eq!(split_provider(plain).err().as_deref(), Some(BAD_CREDENTIAL));
		}
	}

	#[test]
	fn every_provider_is_named_on_screen_by_its_label() {
		for provider in [
			Provider::Backblaze,
			Provider::Aws,
			Provider::Gcs,
			Provider::R2,
			Provider::S3,
		] {
			assert_eq!(Provider::parse(provider.name()), Some(provider));
			assert_eq!(
				Some(provider.label()),
				profiles::provider_label(provider.name())
			);
		}
		assert_eq!(Provider::R2.label(), "Cloudflare R2");
	}

	#[test]
	fn a_backblaze_region_must_be_a_plain_label() {
		assert_eq!(
			Provider::Backblaze.endpoint("eu-central-003").unwrap(),
			(
				"https://s3.eu-central-003.backblazeb2.com".to_string(),
				"eu-central-003"
			)
		);
		let client = Client::new();
		for bad in [
			"vaults\0\0id\0secret",
			"vaults\0US-WEST-004\0id\0secret",
			"vaults\0us-west-004.evil.com\0id\0secret",
			"vaults\0us-west-004/x\0id\0secret",
			"Vaults\0us-west-004\0id\0secret",
			"vaults\0us-west-004\0\0secret",
			"vaults\0us-west-004\0id\0",
			"vaults\0us-west-004\0id\0secret\0extra",
		] {
			let err = Provider::Backblaze
				.build(&client, bad.as_bytes(), "vault", None, Precondition::None)
				.err();
			assert_eq!(err.as_deref(), Some(BAD_CREDENTIAL), "{bad:?}");
		}
	}
}
