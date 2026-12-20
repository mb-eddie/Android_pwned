#!/usr/bin/env python3
"""Apply certificate-pinning bypass smali patches to a decoded Allsafe APK tree.

The patches work at the application/OkHttp layer, so no Android resource
rebuild is required:

  1. okhttp3.CertificatePinner.check$okhttp()  -> return-void
     Disables OkHttp's certificate pin enforcement.
  2. okhttp3.internal.platform.Platform.platformTrustManager()
     -> returns a custom X509TrustManager that accepts every certificate.
  3. okhttp3.internal.tls.BasicCertificateChainCleaner.clean()
     -> returns the peer chain unchanged (no extra chain validation).
  4. okhttp3.OkHttpClient$Builder.<init>()V
     -> pre-configures an HTTP proxy pointing at the intercepting proxy.

Usage:
    patch_smali.py <decoded_dir> [--proxy-host HOST] [--proxy-port PORT]
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

TRUST_ALL_MANAGER = """\
.class public final Lokhttp3/internal/platform/TrustAllTrustManager;
.super Ljava/lang/Object;
.source "TrustAllTrustManager.java"

# interfaces
.implements Ljavax/net/ssl/X509TrustManager;


# direct methods
.method public constructor <init>()V
    .locals 0

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public checkClientTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V
    .locals 0
    .param p1, "chain"    # [Ljava/security/cert/X509Certificate;
    .param p2, "authType"    # Ljava/lang/String;

    return-void
.end method

.method public checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V
    .locals 0
    .param p1, "chain"    # [Ljava/security/cert/X509Certificate;
    .param p2, "authType"    # Ljava/lang/String;

    return-void
.end method

.method public getAcceptedIssuers()[Ljava/security/cert/X509Certificate;
    .locals 1

    const/4 v0, 0x0

    new-array v0, v0, [Ljava/security/cert/X509Certificate;

    return-object v0
.end method
"""


def replace_single_method(text: str, pattern: re.Pattern[str], replacement: str, label: str) -> str:
    patched, count = pattern.subn(replacement, text)
    if count != 1:
        raise SystemExit(f"[!] {label}: expected 1 match, found {count}")
    print(f"[+] {label}")
    return patched


def patch_pinner(decoded: Path) -> None:
    path = decoded / "smali_classes7/okhttp3/CertificatePinner.smali"
    src = path.read_text(encoding="utf-8")
    pattern = re.compile(
        r"\.method public final check\$okhttp\(Ljava/lang/String;"
        r"Lkotlin/jvm/functions/Function0;\)V\n.*?\.end method",
        re.S,
    )
    replacement = """\
.method public final check$okhttp(Ljava/lang/String;Lkotlin/jvm/functions/Function0;)V
    .locals 0
    .param p1, "hostname"    # Ljava/lang/String;
    .param p2, "cleanedPeerCertificatesFn"    # Lkotlin/jvm/functions/Function0;

    return-void
.end method"""
    path.write_text(replace_single_method(src, pattern, replacement, "CertificatePinner.check$okhttp -> return-void"), encoding="utf-8")


def patch_platform_trust_manager(decoded: Path) -> None:
    path = decoded / "smali_classes7/okhttp3/internal/platform/Platform.smali"
    src = path.read_text(encoding="utf-8")
    pattern = re.compile(
        r"\.method public platformTrustManager\(\)Ljavax/net/ssl/X509TrustManager;\n.*?\.end method",
        re.S,
    )
    replacement = """\
.method public platformTrustManager()Ljavax/net/ssl/X509TrustManager;
    .locals 1

    new-instance v0, Lokhttp3/internal/platform/TrustAllTrustManager;

    invoke-direct {v0}, Lokhttp3/internal/platform/TrustAllTrustManager;-><init>()V

    return-object v0
.end method"""
    path.write_text(
        replace_single_method(src, pattern, replacement, "Platform.platformTrustManager -> TrustAllTrustManager"),
        encoding="utf-8",
    )

    helper = decoded / "smali_classes7/okhttp3/internal/platform/TrustAllTrustManager.smali"
    helper.write_text(TRUST_ALL_MANAGER, encoding="utf-8")
    print(f"[+] Wrote {helper.relative_to(decoded)}")


def patch_chain_cleaner(decoded: Path) -> None:
    path = decoded / "smali_classes7/okhttp3/internal/tls/BasicCertificateChainCleaner.smali"
    src = path.read_text(encoding="utf-8")
    pattern = re.compile(
        r"\.method public clean\(Ljava/util/List;Ljava/lang/String;\)Ljava/util/List;\n.*?\.end method",
        re.S,
    )
    replacement = """\
.method public clean(Ljava/util/List;Ljava/lang/String;)Ljava/util/List;
    .locals 0
    .param p1, "chain"    # Ljava/util/List;
    .param p2, "hostname"    # Ljava/lang/String;

    return-object p1
.end method"""
    path.write_text(replace_single_method(src, pattern, replacement, "BasicCertificateChainCleaner.clean -> identity"), encoding="utf-8")


def patch_okhttp_proxy(decoded: Path, host: str, port: int) -> None:
    path = decoded / "smali_classes7/okhttp3/OkHttpClient$Builder.smali"
    src = path.read_text(encoding="utf-8")
    match = re.search(r"\.method public constructor <init>\(\)V\n.*?\.end method", src, re.S)
    if not match:
        raise SystemExit("[!] OkHttpClient$Builder.<init>()V not found")

    block = match.group(0)
    if block.count("    .locals 2\n") != 1:
        raise SystemExit("[!] Unexpected .locals in OkHttpClient$Builder.<init>()V")
    block = block.replace("    .locals 2\n", "    .locals 3\n", 1)

    escaped_host = host.replace("\\", "\\\\").replace('"', '\\"')
    proxy_smali = f"""\
    new-instance v0, Ljava/net/InetSocketAddress;
    const-string v1, "{escaped_host}"
    const/16 v2, {hex(port)}
    invoke-static {{v1, v2}}, Ljava/net/InetSocketAddress;->createUnresolved(Ljava/lang/String;I)Ljava/net/InetSocketAddress;
    move-result-object v0

    new-instance v1, Ljava/net/Proxy;
    sget-object v2, Ljava/net/Proxy$Type;->HTTP:Ljava/net/Proxy$Type;
    invoke-direct {{v1, v2, v0}}, Ljava/net/Proxy;-><init>(Ljava/net/Proxy$Type;Ljava/net/SocketAddress;)V

    iput-object v1, p0, Lokhttp3/OkHttpClient$Builder;->proxy:Ljava/net/Proxy;
"""
    marker = "    return-void\n.end method"
    if marker not in block:
        raise SystemExit("[!] return-void not found in OkHttpClient$Builder.<init>()V")
    block = block.replace(marker, proxy_smali + "\n" + marker, 1)
    src = src[: match.start()] + block + src[match.end() :]
    path.write_text(src, encoding="utf-8")
    print(f"[+] OkHttpClient.Builder default proxy -> {host}:{port}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("decoded_dir", type=Path)
    parser.add_argument("--proxy-host", default="192.168.240.1")
    parser.add_argument("--proxy-port", type=int, default=8080)
    args = parser.parse_args()

    decoded = args.decoded_dir.resolve()
    if not decoded.is_dir():
        raise SystemExit(f"[!] decoded directory not found: {decoded}")

    patch_pinner(decoded)
    patch_platform_trust_manager(decoded)
    patch_chain_cleaner(decoded)
    patch_okhttp_proxy(decoded, args.proxy_host, args.proxy_port)


if __name__ == "__main__":
    main()
