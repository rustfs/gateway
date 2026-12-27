# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Verify the RustFS host's legacy and deferred-refusal metadata listing handlers."""

HELPERS = "rustfs/src/server/gateway_handlers/mod.rs"


def verify(host, read, function, one, shapes, fail, *, with_bucket_engine):
    """Return whether the installed handler checks deferred SSE refusals and counts the operation."""
    call = one(
        r"impl<O: Listing> Handler<O> for Listings\s*\{\s*async fn call\([^{}]+\{\s*"
        r"self\.serve\(request\)\.await(?P<legacy>\.map_err\(handler_error\))?\s*\}\s*\}",
        host, "active handler", fail,
    )
    admit = r"let mut envelope = access::admit\(&self.server_ctx, request\.context\(\)\)"
    bucket = r"let bucket = request \.context\(\) \.bucket\(\) \.ok_or_else\(\|\| "
    missing = r's3_error!\(InternalError, "[^"]*"\)'
    owned = r"\? \.as_str\(\) \.to_owned\(\); "
    engine_admission = r"refuse_unrouted\(&bucket, O::NAME\)\?; " if with_bucket_engine else ""
    answer = (
        engine_admission
        + r"let body = metadata_listing::answer\(&envelope, O::LISTING, bucket\)\.await\?; "
        r'Ok\(Resp::new\(AdminResponse::bytes\("application/xml", body\)\)\)'
    )
    if call["legacy"]:
        shapes(admit + r"\.await\?; " + bucket + missing + r"\)" + owned
               + r"metadata_listing::authorize\(&mut envelope, O::LISTING, &bucket\)\.await\?; " + answer,
               function(host, "serve"), "listing authorization order")
        return False

    directory_guard = (
        r"let app_ctx = self\.server_ctx\.app_context\(\); "
        r"if crate::app::express_usecase::ExpressUsecase::resolve_directory_target\(app_ctx\.as_deref\(\), &bucket\) "
        r"\.await \.is_some\(\) \{ return Err\(handler_error\(s3_error!\( "
        r'NotImplemented, "Metadata listing is not supported on S3 Express One Zone directory buckets" '
        r"\)\)\); \} "
        if "express_usecase::" in host else ""
    )
    shapes(admit + r"\s*\.await\s*\.map_err\(handler_error\)\?; " + bucket + r"handler_error\(" + missing + r"\)\)" + owned
           + directory_guard
           + r"let authorized = metadata_listing::authorize\(&mut envelope, O::LISTING, &bucket\)\.await; "
           + r"let deferred = request\.sse\(\)\.deferred_refusal\(\)\.map\(\|refusal\| refusal\.error\(\)\.clone\(\)\); "
           + r"super::authorized_then\(authorized, deferred, \|\| \{ record_s3_op\(O::METRIC\); async move \{ "
           + answer + r" \} \}\)\s*\.await", function(host, "serve"), "counted listing authorization order")
    shapes(r"authorized\.map_err\(handler_error\)\?; if let Some\(refusal\) = deferred \{ return Err\(refusal\); \} "
           r"execute\(\)\.await\.map_err\(handler_error\)", function(read(HELPERS), "authorized_then"),
           "listing deferred refusal")
    return True
