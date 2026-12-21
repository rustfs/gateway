// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Selects the XML request reader for a routed operation.
//!
//! Responsible for: the RustFS preset and explicit legacy replay.
//! NOT responsible for: rule validation or persistence, which belong to the handler.
//! Upstream: ServiceBuilder. Downstream: ViewPolicy and the core document decoder.

use rustfs_gateway_core::{DocumentReading, MetaView};

use super::ServiceBuilder;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum RequestDocuments {
    #[default]
    Model,
    RustFsProfile,
    Legacy,
}

impl RequestDocuments {
    pub(super) fn apply<'a>(self, operation: &str, meta: MetaView<'a>) -> MetaView<'a> {
        match (self, operation) {
            (Self::Model, _) | (Self::RustFsProfile, "PutBucketCors") => meta.with_document_reading(DocumentReading::Tree),
            (
                Self::RustFsProfile,
                "PutPublicAccessBlock" | "PutObjectLockConfiguration" | "PutObjectRetention" | "PutObjectLegalHold",
            ) => meta.with_strict_rustfs_document(),
            (Self::RustFsProfile, "PutBucketLifecycleConfiguration") => meta.with_rustfs_lifecycle_document(),
            (Self::RustFsProfile | Self::Legacy, _) => meta.with_document_reading(DocumentReading::RustFs),
        }
    }
}

impl ServiceBuilder {
    /// Read PutBucketCors with the S3 model and other request documents with the RustFS reader.
    ///
    /// Public access block and all three Object Lock writes reject unknown root elements
    /// while keeping the RustFS scalar and duplicate checks.
    /// Lifecycle writes include literal CDATA in text, booleans, integers and dates.
    /// The CORS model skips unknown XML members. The handler must still call [`crate::validate_cors`]
    /// before storing rules. This does not change CORS preflight handling.
    /// Call [`Self::read_request_documents_as_rustfs`] afterwards to replay the legacy reader.
    #[must_use]
    pub fn read_rustfs_profile_documents(mut self) -> Self {
        self.view_policy.document_reading = RequestDocuments::RustFsProfile;
        self
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http_body_util::Full;
    use rustfs_gateway_core::TargetKind;

    use crate::{ErrorCode, OperationCodec, RequestBody, dto};
    use rustfs_gateway_http::{Limits, WireRequest};

    use super::*;

    #[test]
    fn the_explicit_reader_replaces_the_preset_in_the_report() {
        let switches = ServiceBuilder::new()
            .rustfs_profile()
            .read_request_documents_as_rustfs()
            .legacy_switches();
        assert!(switches.contains("read_request_documents_as_rustfs"));
        assert!(!switches.contains("read_rustfs_profile_documents"));
    }

    #[test]
    fn n_public_access_block_keeps_its_root_policy_after_framing() -> Result<(), String> {
        let body = Bytes::from_static(
            b"<PublicAccessBlockConfiguration><FutureSetting>true</FutureSetting></PublicAccessBlockConfiguration>",
        );
        check_root_policy::<dto::PutPublicAccessBlock>(
            TargetKind::Bucket,
            "/bucket?publicAccessBlock",
            body,
            "c+20IcjRULEBsojgTR51FA==",
        )
    }

    #[test]
    fn n_object_lock_keeps_its_root_policy_after_framing() -> Result<(), String> {
        let body = Bytes::from_static(b"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><FutureSetting>true</FutureSetting></ObjectLockConfiguration>");
        check_root_policy::<dto::PutObjectLockConfiguration>(
            TargetKind::Bucket,
            "/bucket?object-lock",
            body,
            "SoKYcitkqjMHoGtMfYlatg==",
        )
    }

    #[test]
    fn n_retention_keeps_its_root_policy_after_framing() -> Result<(), String> {
        let body = Bytes::from_static(b"<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2030-01-01T00:00:00.000Z</RetainUntilDate><FutureSetting>true</FutureSetting></Retention>");
        check_root_policy::<dto::PutObjectRetention>(
            TargetKind::Object,
            "/bucket/key?retention",
            body,
            "8dz14NucC9LSfIl8DcYGtg==",
        )
    }

    #[test]
    fn n_legal_hold_keeps_its_root_policy_after_framing() -> Result<(), String> {
        let body = Bytes::from_static(b"<LegalHold><Status>ON</Status><FutureSetting>true</FutureSetting></LegalHold>");
        check_root_policy::<dto::PutObjectLegalHold>(
            TargetKind::Object,
            "/bucket/key?legal-hold",
            body,
            "ibFR+KexrdlGcofHgLDsyw==",
        )
    }

    fn check_root_policy<O: OperationCodec>(kind: TargetKind, target: &str, body: Bytes, md5: &str) -> Result<(), String> {
        let request = http::Request::put(target)
            .header("host", "s3.example")
            .header("content-md5", md5)
            .body(())
            .map_err(|e| e.to_string())?;
        let wire = WireRequest::accept(request, &Limits::default()).map_err(|e| format!("{e:?}"))?;
        let decode = |builder: ServiceBuilder| -> Result<_, String> {
            let meta = MetaView::of(&wire, kind).map_err(|e| format!("{e:?}"))?;
            let meta = builder.view_policy.apply::<Full<Bytes>>(O::NAME, meta, None);
            let framed = meta.with_framed_content_length(body.len() as u64);
            Ok(O::decode(&framed, RequestBody::Buffered(body.clone()))
                .err()
                .map(|error| error.code().clone()))
        };
        let preset = ServiceBuilder::new().rustfs_profile();
        let replay = ServiceBuilder::new().rustfs_profile().read_request_documents_as_rustfs();
        assert_eq!(decode(preset)?, Some(ErrorCode::MALFORMED_XML));
        assert_eq!(decode(replay)?, None);
        Ok(())
    }

    fn decode_lifecycle(
        builder: ServiceBuilder,
        inner: &str,
    ) -> Result<Result<dto::PutBucketLifecycleConfigurationInput, crate::CodecError>, String> {
        let request = http::Request::put("/bucket?lifecycle")
            .header("host", "s3.example")
            .header("x-amz-checksum-crc32", "AAAAAA==")
            .body(())
            .map_err(|e| e.to_string())?;
        let wire = WireRequest::accept(request, &Limits::default()).map_err(|e| format!("{e:?}"))?;
        let meta = MetaView::of(&wire, TargetKind::Bucket).map_err(|e| format!("{e:?}"))?;
        let meta = builder
            .view_policy
            .apply::<Full<Bytes>>("PutBucketLifecycleConfiguration", meta, None);
        let xml = format!("<LifecycleConfiguration>{inner}</LifecycleConfiguration>");
        Ok(dto::PutBucketLifecycleConfiguration::decode(
            &meta,
            RequestBody::Buffered(Bytes::from(xml)),
        ))
    }

    fn lifecycle_rule(prefix: &str, flag: &str) -> String {
        format!(
            "<Rule><Filter><Prefix>{prefix}</Prefix></Filter><Status>Enabled</Status>\
             <Expiration><ExpiredObjectDeleteMarker>{flag}</ExpiredObjectDeleteMarker></Expiration></Rule>"
        )
    }

    #[test]
    fn lifecycle_cdata_keeps_the_filter_scope() -> Result<(), String> {
        let prefix = |builder, raw| -> Result<_, String> {
            let input = decode_lifecycle(builder, &lifecycle_rule(raw, "true"))?.map_err(|e| format!("{e:?}"))?;
            Ok(input
                .lifecycle_configuration
                .and_then(|c| c.rules.into_iter().next())
                .and_then(|r| r.filter)
                .and_then(|f| f.prefix))
        };
        let preset = || ServiceBuilder::new().rustfs_profile();
        let whole = "<![CDATA[logs/archive/]]>";
        let mixed = "logs/<![CDATA[&amp;]]>&amp;<![CDATA[archive/]]>";
        assert_eq!(prefix(preset(), whole)?.as_deref(), Some("logs/archive/"));
        assert_eq!(prefix(preset(), mixed)?.as_deref(), Some("logs/&amp;&archive/"));
        assert_eq!(prefix(preset().read_request_documents_as_rustfs(), mixed)?.as_deref(), Some("logs/&"));
        Ok(())
    }

    #[test]
    fn lifecycle_cdata_contributes_to_marker_flags() -> Result<(), String> {
        let body = lifecycle_rule("logs/", "tr<![CDATA[ue]]>");
        let input = decode_lifecycle(ServiceBuilder::new().rustfs_profile(), &body)?.map_err(|e| format!("{e:?}"))?;
        let rule = input
            .lifecycle_configuration
            .and_then(|config| config.rules.into_iter().next())
            .ok_or("missing rule")?;
        assert_eq!(rule.expiration.and_then(|e| e.expired_object_delete_marker), Some(true));
        Ok(())
    }

    #[test]
    fn n_lifecycle_cdata_cannot_disappear_from_a_scalar() -> Result<(), String> {
        for body in [
            lifecycle_rule("<![CDATA[logs/\0]]>", "true"),
            lifecycle_rule("logs/", "true<![CDATA[x]]>"),
            lifecycle_rule("logs/", "<![CDATA[not-]]>false"),
            lifecycle_rule("logs/", "false<![CDATA[\0]]>"),
        ] {
            let error = decode_lifecycle(ServiceBuilder::new().rustfs_profile(), &body)?
                .err()
                .ok_or("accepted invalid scalar")?;
            assert_eq!(error.code(), &ErrorCode::MALFORMED_XML, "{body}");
        }
        Ok(())
    }

    #[test]
    fn the_preset_reports_unreadable_dates_without_relaxing_the_document() -> Result<(), String> {
        let preset = |body: &str| decode_lifecycle(ServiceBuilder::new().rustfs_profile(), body);
        let rule = |action: &str| format!("<Rule><Filter/><Status>Enabled</Status>{action}</Rule>");
        let expiration = |date: &str| rule(&format!("<Expiration><Date>{date}</Date></Expiration>"));

        for (body, member) in [
            (expiration("tomorrow"), "Date"),
            (expiration("2031-02-29T00:00:00Z"), "Date"),
            (expiration("2031-01-01T00:00:00Z<![CDATA[.5]]>"), "Date"),
            (
                rule("<Transition><Date>tomorrow</Date><StorageClass>GLACIER</StorageClass></Transition>"),
                "Date",
            ),
            (
                format!("<ExpiryUpdatedAt>tomorrow</ExpiryUpdatedAt>{}", expiration("2031-01-01T00:00:00Z")),
                "ExpiryUpdatedAt",
            ),
        ] {
            let error = preset(&body)?.err().ok_or_else(|| format!("accepted {body}"))?;
            assert_eq!((error.code(), error.member()), (&ErrorCode::INVALID_ARGUMENT, Some(member)), "{body}");
        }
        for value in ["2031-01-01T00:00:00.0000000001Z", "2031-01-01X00:00:00Z"] {
            let error = preset(&expiration(value))?.err().ok_or_else(|| format!("accepted {value}"))?;
            assert_eq!(error.code(), &ErrorCode::INVALID_ARGUMENT, "{value}");
        }
        for body in [
            expiration("2031-01-01T00:00:00+0000"),
            expiration("tomorrow</Date><Date>2031-01-01T00:00:00Z"),
            expiration("<Unexpected/>"),
        ] {
            let error = preset(&body)?.err().ok_or_else(|| format!("accepted {body}"))?;
            assert_eq!(error.code(), &ErrorCode::MALFORMED_XML, "{body}");
        }
        let legacy = ServiceBuilder::new().rustfs_profile().read_request_documents_as_rustfs();
        let error = decode_lifecycle(legacy, &expiration("tomorrow"))?
            .err()
            .ok_or("accepted legacy date")?;
        assert_eq!(error.code(), &ErrorCode::MALFORMED_XML);
        let date = |raw: &str| -> Result<_, String> {
            let input = preset(&expiration(raw))?.map_err(|e| format!("{e:?}"))?;
            let rule = input
                .lifecycle_configuration
                .and_then(|config| config.rules.into_iter().next());
            rule.and_then(|r| r.expiration)
                .and_then(|e| e.date)
                .ok_or_else(|| format!("missing date for {raw}"))
        };
        assert_eq!(date("2031-01-01T00:00:00.0000000000Z")?, date("2031-01-01T00:00:00Z")?);
        assert_eq!(date("203<![CDATA[1]]>-01-01T00:00:00Z")?, date("2031-01-01T00:00:00Z")?);
        Ok(())
    }

    #[test]
    fn only_explicit_replay_truncates_lifecycle_days() -> Result<(), String> {
        let body = "<Rule><Filter/><Status>Enabled</Status><Expiration><Days>7days</Days></Expiration></Rule>";
        let decode = |builder| decode_lifecycle(builder, body);
        let replay = ServiceBuilder::new().rustfs_profile().read_request_documents_as_rustfs();
        let input = decode(replay)?.map_err(|e| format!("{e:?}"))?;
        let rule = input
            .lifecycle_configuration
            .and_then(|config| config.rules.into_iter().next());
        assert_eq!(rule.and_then(|r| r.expiration).and_then(|e| e.days), Some(7));
        let error = decode(ServiceBuilder::new().rustfs_profile())?
            .err()
            .ok_or("accepted partial days")?;
        assert_eq!((error.code(), error.member()), (&ErrorCode::INVALID_ARGUMENT, Some("Days")));
        Ok(())
    }

    #[test]
    fn only_cors_switches_to_the_tree_reader() -> Result<(), String> {
        let request = http::Request::put("/bucket?cors")
            .header("host", "s3.example")
            .body(())
            .map_err(|e| e.to_string())?;
        let wire = WireRequest::accept(request, &Limits::default()).map_err(|e| format!("{e:?}"))?;
        let reading = |builder: &ServiceBuilder, operation| -> Result<_, String> {
            let meta = MetaView::of(&wire, TargetKind::Bucket).map_err(|e| format!("{e:?}"))?;
            Ok(builder
                .view_policy
                .apply::<Full<Bytes>>(operation, meta, None)
                .document_reading())
        };
        let preset = ServiceBuilder::new().rustfs_profile();
        let replay = ServiceBuilder::new().rustfs_profile().read_request_documents_as_rustfs();
        assert_eq!(reading(&preset, "PutBucketCors")?, DocumentReading::Tree);
        assert_eq!(reading(&replay, "PutBucketCors")?, DocumentReading::RustFs);
        for operation in ["PutBucketVersioning", "PutBucketLifecycleConfiguration"] {
            assert_eq!(reading(&preset, operation)?, DocumentReading::RustFs);
            assert_eq!(reading(&ServiceBuilder::new(), operation)?, DocumentReading::Tree);
        }
        Ok(())
    }
}
