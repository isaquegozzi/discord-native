//! Opt-in linking only. Never downloads packages or runs a native dependency build.
use std::{
    env,
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const LIBDAVE_REV: &str = "8de72b1f8a2ac3c5a5270755bb8091a62e3c6169";

fn run(command: &mut Command) {
    assert!(
        command
            .status()
            .expect("native compiler tool missing")
            .success(),
        "DAVE adapter build failed"
    );
}

fn path_arg(flag: &str, path: &Path) -> OsString {
    let mut arg = OsString::from(flag);
    arg.push(path);
    arg
}

fn compile_object(cxx: &OsStr, source: &Path, object: &Path, includes: &[PathBuf], msvc: bool) {
    let mut command = Command::new(cxx);
    if msvc {
        // /MD must match the prefix's release dynamic CRT. The archive suffix
        // cannot prove this; its producer must supply matching build evidence.
        command
            .args([
                "/nologo", "/std:c++17", "/O2", "/EHsc", "/bigobj", "/utf-8", "/MD", "/c",
            ])
            .arg(source)
            .arg(path_arg("/Fo", object));
        for include in includes {
            command.arg(path_arg("/I", include));
        }
    } else {
        command
            .args(["-std=c++17", "-O2", "-fPIC", "-c"])
            .arg(source);
        for include in includes {
            command.arg("-I").arg(include);
        }
        command.arg("-o").arg(object);
    }
    run(&mut command);
}

fn native_archive(prefix: &Path, name: &str, msvc: bool) -> PathBuf {
    let names = if msvc {
        vec![format!("{name}.lib"), format!("lib{name}.lib")]
    } else {
        vec![format!("lib{name}.a")]
    };
    names
        .iter()
        .map(|name| prefix.join("lib").join(name))
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("missing native library {name}: expected {names:?} in prefix/lib"))
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(dave_native)");
    println!("cargo:rustc-check-cfg=cfg(dave_pending_exports)");
    println!("cargo:rustc-check-cfg=cfg(dave_fixtures)");
    println!("cargo:rustc-check-cfg=cfg(dave_offline_workload)");
    for variable in [
        "DAVE_NATIVE_PREFIX",
        "DAVE_TEST_FIXTURES",
        "DAVE_SOURCE_DIR",
        "DAVE_CXX",
        "DAVE_AR",
        "CXX",
        "AR",
        "TARGET",
        "CARGO_CFG_TARGET_FEATURE",
    ] {
        println!("cargo:rerun-if-env-changed={variable}");
    }
    println!("cargo:rerun-if-changed=build.rs");
    // Exact public MIT sources copied from cpp/test at LIBDAVE_REV; license is
    // retained alongside them. Offline workload support is independent of the
    // opt-in dave_fixtures test-suite cfg and requires no source tree in work/.
    // The existing standalone native-check script compiles this build.rs using
    // an absolute input path without Cargo's CARGO_MANIFEST_DIR.
    let manifest = env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(file!()).parent().unwrap().to_path_buf());
    let vendor = manifest.join("vendor/dave-fixture");
    for file in [
        "external_sender.h",
        "external_sender.cpp",
        "mls/parameters.h",
        "mls/util.h",
        "LICENSE",
    ] {
        println!("cargo:rerun-if-changed={}", vendor.join(file).display());
    }
    let Some(prefix) = env::var_os("DAVE_NATIVE_PREFIX") else {
        return;
    };
    // build.rs runs on HOST. Only Cargo's TARGET selects the native ABI/flags.
    // Retain the existing native-only standalone helper when Cargo is absent;
    // cross-target standalone invocations must explicitly supply TARGET.
    let target = env::var("TARGET").unwrap_or_else(|_| {
        assert!(
            env::var_os("CARGO_MANIFEST_DIR").is_none(),
            "Cargo TARGET missing"
        );
        format!("{}-standalone-{}", env::consts::ARCH, env::consts::OS)
    });
    let msvc = target.ends_with("-windows-msvc");
    let linux = target.contains("-linux-") || target.ends_with("-linux");
    assert!(
        !target.contains("windows") || msvc,
        "native DAVE Windows path requires an explicit *-pc-windows-msvc TARGET; GNU/MinGW is unverified"
    );
    if msvc {
        assert!(
            !env::var("CARGO_CFG_TARGET_FEATURE")
                .unwrap_or_default()
                .split(',')
                .any(|feature| feature == "crt-static"),
            "DAVE MSVC adapter requires Rust's dynamic CRT and a matching /MD native prefix"
        );
    }
    let prefix = if msvc {
        // Avoid canonicalize's Windows verbatim prefix in external tool args.
        // Existence/provenance are still checked below; do not strip UNC roots.
        let path = PathBuf::from(prefix);
        let path = if path.is_absolute() {
            path
        } else {
            env::current_dir().unwrap().join(path)
        };
        assert!(path.is_dir(), "DAVE_NATIVE_PREFIX missing");
        path
    } else {
        PathBuf::from(prefix)
            .canonicalize()
            .expect("DAVE_NATIVE_PREFIX missing")
    };
    let provenance = prefix.join("DAVE_REVISION");
    assert_eq!(
        fs::read_to_string(&provenance)
            .expect("missing native DAVE provenance")
            .trim(),
        LIBDAVE_REV,
        "native prefix has an unsupported libdave revision"
    );
    println!("cargo:rerun-if-changed={}", provenance.display());
    let pending_exports = prefix.join("DAVE_PENDING_EXPORTS.json");
    println!("cargo:rerun-if-changed={}", pending_exports.display());
    if pending_exports.is_file() {
        println!("cargo:rustc-cfg=dave_pending_exports");
    }

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let source = out.join("dave_guard.cpp");
    fs::write(&source, ADAPTER).unwrap();
    let cxx = env::var_os("DAVE_CXX")
        .or_else(|| env::var_os("CXX"))
        .unwrap_or_else(|| if msvc { "cl.exe" } else { "c++" }.into());
    let extension = if msvc { "obj" } else { "o" };
    let includes = [prefix.join("include"), prefix.join("include/mlspp")];
    let object = out.join(format!("dave_guard.{extension}"));
    compile_object(&cxx, &source, &object, &includes, msvc);
    let mut objects = vec![object];
    let delivery = out.join("dave_offline_delivery.cpp");
    fs::write(&delivery, OFFLINE_DELIVERY).unwrap();
    for (index, file) in [delivery, vendor.join("external_sender.cpp")]
        .iter()
        .enumerate()
    {
        let object = out.join(format!("dave_offline_delivery{index}.{extension}"));
        let includes = [includes[0].clone(), includes[1].clone(), vendor.clone()];
        compile_object(&cxx, file, &object, &includes, msvc);
        objects.push(object);
    }
    println!("cargo:rustc-cfg=dave_offline_workload");
    if env::var("DAVE_TEST_FIXTURES").as_deref() == Ok("1") {
        println!("cargo:rustc-cfg=dave_fixtures");
    }
    // Recreate rather than append: stale test objects must not survive a rebuild.
    let archive = out.join(if msvc {
        "dave_guard.lib"
    } else {
        "libdave_guard.a"
    });
    if archive.exists() {
        fs::remove_file(&archive).unwrap();
    }
    let ar = env::var_os("DAVE_AR")
        .or_else(|| env::var_os("AR"))
        .unwrap_or_else(|| if msvc { "lib.exe" } else { "ar" }.into());
    let mut archive_command = Command::new(ar);
    if msvc {
        archive_command
            .arg("/nologo")
            .arg(path_arg("/OUT:", &archive));
    } else {
        archive_command.arg("crs").arg(&archive);
    }
    run(archive_command.args(objects));
    println!("cargo:rustc-link-search=native={}", out.display());
    println!(
        "cargo:rustc-link-search=native={}",
        prefix.join("lib").display()
    );
    println!("cargo:rustc-link-lib=static=dave_guard");
    for name in ["dave", "mlspp", "hpke", "tls_syntax", "bytes"] {
        let archive = native_archive(&prefix, name, msvc);
        println!("cargo:rerun-if-changed={}", archive.display());
        // MSVC prefixes may name the library dave.lib or libdave.lib. Emit
        // the selected stem so rustc resolves the same file we checked.
        let link_name = if msvc {
            archive.file_stem().unwrap().to_str().unwrap()
        } else {
            name
        };
        println!("cargo:rustc-link-lib=static={link_name}");
    }
    if msvc {
        // Never silently omit crypto. A Windows prefix must provide a matching
        // crypto.lib/libcrypto.lib (and any runtime DLLs/transitive link needs).
        let crypto = native_archive(&prefix, "crypto", true);
        println!("cargo:rerun-if-changed={}", crypto.display());
        println!(
            "cargo:rustc-link-lib={}",
            crypto.file_stem().unwrap().to_str().unwrap()
        );
    } else {
        println!("cargo:rustc-link-lib=crypto");
    }
    if linux {
        println!("cargo:rustc-link-lib=stdc++");
    }
    println!("cargo:rustc-cfg=dave_native");
}

// Independent exception shield over the pinned public dave.h. No C++ exception
// crosses Rust's C ABI. Native noexcept functions can still abort on OOM; this
// is a process-level limitation of upstream, not a recoverable Rust error.
const ADAPTER: &str = r#"
#include <dave/dave.h>
#include <mls/messages.h>
#include <memory>
#include <string>
#include <vector>
#include <cstring>
#include <cstdlib>
#include <atomic>
struct Session {
    DAVESessionHandle handle = nullptr;
    uint64_t group;
    std::string user;
    std::atomic<int> failed{0};
    ~Session() { if (handle) daveSessionDestroy(handle); }
};
// Closed numeric classes only. Never retain/log callback strings: native errors
// can contain member identities, MLS bytes or other authenticated-session data.
static void failure(const char*, const char* reason, void* data) {
    int code = 101;
    if (reason) {
        if (!std::strcmp(reason, "Unexpected group ID in Welcome")) code = 102;
        else if (!std::strcmp(reason, "Welcome message lists unrecognized user ID")) code = 103;
        else if (!std::strcmp(reason, "Welcome message lists unexpected external sender")) code = 104;
        else if (!std::strcmp(reason, "Missing external sender when processing Welcome") ||
                 !std::strcmp(reason, "Welcome message missing external sender extension")) code = 105;
        else if (!std::strcmp(reason, "Welcome message lists unexpected external sender count")) code = 106;
        else if (!std::strcmp(reason, "Unexpected user ID in add proposal")) code = 107;
        else if (!std::strcmp(reason, "Unrecognized proposal revocation")) code = 108;
        else if (!std::strcmp(reason, "Invalid proposal wire format")) code = 109;
    }
    static_cast<Session*>(data)->failed = code;
}
static int failure_status(const Session& s) { const int code = s.failed.load(); return code ? -code : -1; }
static void no_log(DAVELoggingSeverity, const char*, int, const char*) {}
template <typename T> struct Buffer {
    T* data = nullptr;
    ~Buffer() { daveFree(data); }
};
static void copy(const std::vector<uint8_t>& bytes, uint8_t** output, size_t* length) {
    if (bytes.empty()) return;
    *output = static_cast<uint8_t*>(std::malloc(bytes.size()));
    if (!*output) throw std::bad_alloc();
    std::memcpy(*output, bytes.data(), bytes.size()); *length = bytes.size();
}
extern "C" {
void* stage4_session_new(uint64_t group, const char* user) noexcept {
    try {
        daveSetLogSinkCallback(no_log);
        auto session = std::make_unique<Session>();
        session->group = group; session->user = user;
        session->handle = daveSessionCreate(nullptr, nullptr, failure, session.get());
        if (!session->handle || daveMaxSupportedProtocolVersion() != 1) return nullptr;
        daveSessionInit(session->handle, 1, group, user);
        if (session->failed) return nullptr;
        return session.release();
    } catch (...) { return nullptr; }
}
void stage4_session_destroy(void* ptr) noexcept { delete static_cast<Session*>(ptr); }
int stage4_session_call(void* ptr, int op, const uint8_t* data, size_t len,
    const char** ids, size_t count, uint8_t** output, size_t* length) noexcept {
    *output = nullptr; *length = 0;
    try {
        auto& s = *static_cast<Session*>(ptr); s.failed = 0;
        if (op == 0) { daveSessionInit(s.handle, 1, s.group, s.user.c_str()); }
        else if (op == 25) { daveSessionSetExternalSender(s.handle, data, len); }
        else if (op == 26) { daveSessionGetMarshalledKeyPackage(s.handle, output, length); }
        else if (op == 27) {
            daveSessionProcessProposals(s.handle, data, len, ids, count, output, length);
            if (!s.failed && *length) {
                if (!*output || *length > 65536) return -1;
                mlspp::tls::istream input(std::vector<uint8_t>(*output, *output + *length));
                mlspp::MLSMessage message; input >> message;
                if (message.wire_format() != mlspp::WireFormat::mls_public_message) return -1;
                const auto authenticated = mlspp::tls::var::get<mlspp::PublicMessage>(message.message).authenticated_content();
                const auto& content = authenticated.content;
                if (content.content_type() != mlspp::ContentType::commit) return -1;
                const auto& commit = mlspp::tls::var::get<mlspp::Commit>(content.content);
                // DAVE requires at least one proposal reference. Revoking all
                // pending proposals is a valid no-output update, not a new epoch.
                if (commit.proposals.empty()) {
                    daveFree(*output); *output = nullptr; *length = 0;
                }
            }
        }
        else if (op == 100) { daveSessionGetLastEpochAuthenticator(s.handle, output, length); }
        else if (op == 101 && len == 2) { daveSessionSetProtocolVersion(s.handle, (uint16_t(data[0]) << 8) | data[1]); }
        else if (op == 29 || op == 30) {
            void* result = op == 29 ? static_cast<void*>(daveSessionProcessCommit(s.handle, data, len))
                : static_cast<void*>(daveSessionProcessWelcome(s.handle, data, len, ids, count));
            auto destroy = [op](void* p) { if (op == 29) daveCommitResultDestroy(static_cast<DAVECommitResultHandle>(p));
                else daveWelcomeResultDestroy(static_cast<DAVEWelcomeResultHandle>(p)); };
            std::unique_ptr<void, decltype(destroy)> guard(result, destroy);
            if (!result) return failure_status(s);
            // Public libdave distinguishes an obsolete in-flight Commit during
            // reset from invalid MLS. Status 1 means no state/key/output change.
            if (op == 29 && daveCommitResultIsIgnored(static_cast<DAVECommitResultHandle>(result))) return 1;
            if (op == 29 && daveCommitResultIsFailed(static_cast<DAVECommitResultHandle>(result))) return failure_status(s);
            Buffer<uint64_t> roster; size_t size = 0;
            if (op == 29) daveCommitResultGetRosterMemberIds(static_cast<DAVECommitResultHandle>(result),
                &roster.data, &size);
            else daveWelcomeResultGetRosterMemberIds(static_cast<DAVEWelcomeResultHandle>(result),
                &roster.data, &size);
            if (size > 256 || (size && !roster.data)) return -1;
            std::vector<uint8_t> deltas;
            for (size_t i = 0; i < size; ++i) {
                auto id = roster.data[i];
                Buffer<uint8_t> signature; size_t sig_len = 0;
                if (op == 29) daveCommitResultGetRosterMemberSignature(static_cast<DAVECommitResultHandle>(result),
                    id, &signature.data, &sig_len);
                else daveWelcomeResultGetRosterMemberSignature(static_cast<DAVEWelcomeResultHandle>(result),
                    id, &signature.data, &sig_len);
                for (int byte = 7; byte >= 0; --byte) deltas.push_back(static_cast<uint8_t>(id >> (byte * 8)));
                deltas.push_back(sig_len != 0);
            }
            copy(deltas, output, length);
        } else return -1;
        return s.failed ? failure_status(s) : 0;
    } catch (...) { return -1; }
}
void stage4_free(void* ptr) noexcept { daveFree(ptr); }
void* stage4_ratchet(void* ptr, const char* user) noexcept {
    try { return daveSessionGetKeyRatchet(static_cast<Session*>(ptr)->handle, user); }
    catch (...) { return nullptr; }
}
void stage4_ratchet_destroy(void* ptr) noexcept { daveKeyRatchetDestroy(static_cast<DAVEKeyRatchetHandle>(ptr)); }
void* stage4_media_new(int kind) noexcept {
    try { return kind == 0 ? static_cast<void*>(daveEncryptorCreate()) : static_cast<void*>(daveDecryptorCreate()); }
    catch (...) { return nullptr; }
}
void stage4_media_destroy(void* ptr, int kind) noexcept {
    if (kind == 0) daveEncryptorDestroy(static_cast<DAVEEncryptorHandle>(ptr));
    else daveDecryptorDestroy(static_cast<DAVEDecryptorHandle>(ptr));
}
int stage4_media_key(void* ptr, int kind, void* key, uint32_t ssrc) noexcept {
    try {
        if (kind == 0) {
            auto enc = static_cast<DAVEEncryptorHandle>(ptr);
            daveEncryptorSetPassthroughMode(enc, false);
            daveEncryptorAssignSsrcToCodec(enc, ssrc, DAVE_CODEC_OPUS);
            daveEncryptorSetKeyRatchet(enc, static_cast<DAVEKeyRatchetHandle>(key));
            return daveEncryptorHasKeyRatchet(enc) && !daveEncryptorIsPassthroughMode(enc) ? 0 : -1;
        }
        auto dec = static_cast<DAVEDecryptorHandle>(ptr);
        daveDecryptorTransitionToPassthroughMode(dec, false);
        daveDecryptorTransitionToKeyRatchet(dec, static_cast<DAVEKeyRatchetHandle>(key));
        return 0;
    } catch (...) { return -1; }
}
int stage4_media_frame(void* ptr, int kind, uint32_t ssrc, const uint8_t* data, size_t length,
    uint8_t* output, size_t capacity, size_t* written) noexcept {
    *written = 0;
    try {
        if (kind == 0) return daveEncryptorEncrypt(static_cast<DAVEEncryptorHandle>(ptr), DAVE_MEDIA_TYPE_AUDIO,
            ssrc, data, length, output, capacity, written);
        return daveDecryptorDecrypt(static_cast<DAVEDecryptorHandle>(ptr), DAVE_MEDIA_TYPE_AUDIO,
            data, length, output, capacity, written);
    } catch (...) { return -1; }
}
}
"#;

// Public MIT ExternalSender generates ephemeral synthetic keys IN PROCESS.
// Always linked with the backend for the explicit offline workload. Existing
// stage4_fixture_* ABI is shared by offline workload and opt-in native tests.
// Merely linking this object does not construct a helper/session or open I/O.
const OFFLINE_DELIVERY: &str = r#"
#include "external_sender.h"
#include <dave/dave.h>
#include <mls/messages.h>
#include <cstdlib>
#include <cstring>
#include <limits>
extern "C" {
void* stage4_fixture_new(uint64_t group) noexcept {
    try { return new discord::dave::test::ExternalSender(1, group); } catch (...) { return nullptr; }
}
void stage4_fixture_destroy(void* ptr) noexcept { delete static_cast<discord::dave::test::ExternalSender*>(ptr); }
int stage4_fixture_call(void* ptr, int op, uint32_t epoch, const uint8_t* data, size_t len,
    uint8_t** output, size_t* length) noexcept {
    *output = nullptr; *length = 0;
    try {
        if (!ptr || len > 65536 || (op != 25 && op != 27 && op != 29 && op != 30 && op != 32 && op != 33)) return -1;
        if (op != 25 && (!data || len == 0)) return -1;
        auto sender = static_cast<discord::dave::test::ExternalSender*>(ptr);
        std::vector<uint8_t> bytes;
        if (op == 25) bytes = sender->GetMarshalledExternalSender();
        else if (op == 27) {
            // Model the bare-KeyPackage boundary used by public clients, not
            // our Rust encoder. This is a local admission model, not an SFU.
            mlspp::tls::istream input(std::vector<uint8_t>(data, data+len));
            mlspp::KeyPackage kp;
            input >> kp;
            const auto lifetime = mlspp::tls::var::get<mlspp::Lifetime>(kp.leaf_node.content);
            if (!input.empty() || kp.version != mlspp::ProtocolVersion::mls10 ||
                kp.cipher_suite != mlspp::CipherSuite{mlspp::CipherSuite::ID::P256_AES128GCM_SHA256_P256} ||
                kp.leaf_node.credential.type() != mlspp::CredentialType::basic ||
                kp.leaf_node.credential.get<mlspp::BasicCredential>().identity.size() != 8 ||
                !kp.leaf_node.verify(kp.cipher_suite, std::nullopt) ||
                lifetime.not_before != 0 ||
                lifetime.not_after != std::numeric_limits<uint64_t>::max() ||
                !kp.verify()) return -1;
            bytes = sender->ProposeAdd(epoch, mlspp::tls::marshal(kp));
        }
        else if (op == 33) {
            mlspp::tls::istream input(std::vector<uint8_t>(data,data+len));
            bool revoke; std::vector<mlspp::MLSMessage> messages;
            input >> revoke; input >> messages;
            if (revoke || messages.size() != 1) return -1;
            auto content = mlspp::tls::var::get<mlspp::PublicMessage>(messages[0].message).authenticated_content();
            mlspp::CipherSuite suite{mlspp::CipherSuite::ID::P256_AES128GCM_SHA256_P256};
            mlspp::tls::ostream out; out << true;
            out << std::vector<mlspp::bytes_ns::bytes>{suite.ref(content)};
            bytes = out.bytes();
        }
        else if (op == 32) {
            if (len != 4) return -1;
            uint32_t leaf = (uint32_t(data[0]) << 24) | (uint32_t(data[1]) << 16) | (uint32_t(data[2]) << 8) | data[3];
            bytes = sender->ProposeRemove(epoch, leaf);
        }
        else if (op == 29) {
            mlspp::tls::istream input(std::vector<uint8_t>(data,data+len));
            mlspp::MLSMessage commit; input >> commit;
            bytes = mlspp::tls::marshal(commit);
        }
        else {
            auto pair = sender->SplitCommitWelcome(std::vector<uint8_t>(data, data+len));
            bytes = op == 29 ? pair.first : pair.second;
        }
        if (bytes.empty() || bytes.size() > 65536) return -1;
        *output = static_cast<uint8_t*>(std::malloc(bytes.size()));
        if (!*output) return -1;
        std::memcpy(*output, bytes.data(), bytes.size()); *length = bytes.size();
        return 0;
    } catch (...) { return -1; }
}
}
"#;
