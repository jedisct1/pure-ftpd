const std = @import("std");

fn configHeader(b: *std.Build, target: std.Target) *std.Build.Step.ConfigHeader {
    const version = "1.0.54";
    const config = b.addConfigHeader(.{ .include_path = "config.h" }, .{
        .PACKAGE = "pure-ftpd",
        .PACKAGE_VERSION = version,
        .VERSION = version,
        .CONFDIR = "/etc",
        .STATEDIR = "/var",
        .GETGROUPS_T = .gid_t,
        .CONF_SNPRINTF_TYPE = 8,
        .CONF_TCP_SO_SNDBUF = 65536,
        .CONF_TCP_SO_RCVBUF = 65536,
        ._FILE_OFFSET_BITS = 64,
        .STDC_HEADERS = 1,
        .SAFE_GETGROUPS_0 = 1,
    });
    for ([_][]const u8{
        "DIRENT_H",        "FCNTL_H",             "INTTYPES_H",   "LOCALE_H",      "NETINET_IN_H",
        "STDINT_H",        "STRINGS_H",           "STRING_H",     "SYS_IOCTL_H",   "SYS_PARAM_H",
        "SYS_RESOURCE_H",  "SYS_STATVFS_H",       "SYS_TIME_H",   "SYS_UIO_H",     "SYS_WAIT_H",
        "UNISTD_H",        "UTIME_H",             "DEV_URANDOM",  "FILENO",        "GETADDRINFO",
        "GETGROUPS",       "GETHOSTNAME",         "GETLOADAVG",   "GETNAMEINFO",   "GETOPT_LONG",
        "GETPAGESIZE",     "INET_NTOP",           "INET_PTON",    "INITGROUPS",    "MKFIFO",
        "MKNOD",           "MMAP",                "MUNMAP",       "POSIX_TERMIOS", "PREAD",
        "PUTENV",          "RANDOM",              "REALPATH",     "SETEGID",       "SETEUID",
        "SETGROUPS",       "SETLOCALE",           "SETREGID",     "SETREUID",      "SETRLIMIT",
        "SETUSERSHELL",    "SNPRINTF",            "STATVFS",      "STRDUP",        "STRTOULL",
        "STRUCT_ADDRINFO", "STRUCT_TM_TM_GMTOFF", "SYSLOG_NAMES", "TIMEGM",        "TZSET",
        "UTIME",           "UTIMES",              "VSNPRINTF",    "WAITPID",
    }) |feature| config.addValue(b.fmt("HAVE_{s}", .{feature}), bool, true);

    switch (target.os.tag) {
        .linux => config.addValues(.{
            ._GNU_SOURCE = 1,
            .HAVE_CRYPT_H = 1,
            .HAVE_SHADOW_H = 1,
            .USE_SHADOW = 1,
            .HAVE_SETRESGID = 1,
            .HAVE_SETRESUID = 1,
            .HAVE_POSIX_FADVISE = 1,
            .HAVE_SYS_SENDFILE_H = 1,
            .SENDFILE_LINUX = 1,
            .SENDFILE64_LINUX = 1,
        }),
        .macos, .freebsd, .netbsd, .openbsd => {
            config.addValues(.{ .HAVE_SIN_LEN = 1, .HAVE_SS_LEN = 1 });
            if (target.os.tag == .openbsd) config.addValues(.{ .HAVE_GETPWNAM_SHADOW = 1 });
            if (target.os.tag == .freebsd) config.addValues(.{ .SENDFILE_FREEBSD = 1 });
        },
        else => std.debug.panic("Unsupported Pure-FTPd target: {t}", .{target.os.tag}),
    }
    return config;
}

const Program = struct {
    name: []const u8,
    files: []const []const u8,
    sbin: bool = true,
};

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const config = configHeader(b, target.result);
    const everything = b.option(bool, "everything", "Enable the features in configure --with-everything (default: true)") orelse true;
    if (everything) config.addValues(.{
        .WITH_ALTLOG = 1,
        .COOKIE = 1,
        .THROTTLING = 1,
        .RATIOS = 1,
        .QUOTAS = 1,
        .WITH_UPLOAD_SCRIPT = 1,
        .WITH_VIRTUAL_HOSTS = 1,
        .WITH_PUREDB = 1,
        .WITH_EXTAUTH = 1,
        .FTPWHO = 1,
        .WITH_DIRALIASES = 1,
        .PER_USER_LIMITS = 1,
    });
    const tls = b.option(bool, "tls", "Enable TLS with OpenSSL") orelse false;
    if (tls) config.addValues(.{ .WITH_TLS = 1, .HAVE_TLS_SERVER_METHOD = 1, .HAVE_OPENSSL_EC_H = 1 });
    const sodium = b.option(bool, "sodium", "Use libsodium for password hashing") orelse false;
    if (sodium) config.addValues(.{ .HAVE_LIBSODIUM = 1 });

    const base_flags = .{ "-DHAVE_CONFIG_H=1", "-UNDEBUG", "-fwrapv", "-fno-strict-aliasing", "-fstack-protector-all" };
    const lifetime_flags = .{ "-Xclang", "-fexperimental-lifetime-safety-c", "-Werror=lifetime-safety" };
    const has_lifetime_safety = @hasDecl(std.Build, "runFallible") and b.runFallible(&(.{
        b.graph.zig_exe, "clang", "-fsyntax-only", "-x", "c", "-", "-Werror=unknown-warning-option",
    } ++ lifetime_flags), .{ .stderr_behavior = .ignore }) == .success;
    const flags: []const []const u8 = if (has_lifetime_safety) &(base_flags ++ lifetime_flags) else &base_flags;

    for (programs) |program| {
        const mod = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
        mod.addConfigHeader(config);
        mod.addCSourceFiles(.{ .files = program.files, .flags = flags });
        const server = std.mem.eql(u8, program.name, "pure-ftpd");
        if (server) mod.addCMacro("INCLUDE_IO_WRAPPERS", "1");
        if (std.mem.eql(u8, program.name, "pure-mrtginfo")) mod.addCMacro("IN_PURE_MRTGINFO", "1");
        if (server or std.mem.eql(u8, program.name, "pure-pw")) {
            if ((target.result.os.tag == .linux and !target.result.abi.isMusl()) or
                target.result.os.tag == .freebsd or target.result.os.tag == .netbsd)
                mod.linkSystemLibrary("crypt", .{});
            if (sodium) mod.linkSystemLibrary("sodium", .{});
        }
        if (server and tls) {
            mod.linkSystemLibrary("ssl", .{});
            mod.linkSystemLibrary("crypto", .{});
        }
        const exe = b.addExecutable(.{ .name = program.name, .root_module = mod });
        exe.pie = true;
        const install = b.addInstallArtifact(exe, .{
            .dest_dir = if (program.sbin) .{ .override = .{ .custom = "sbin" } } else .default,
        });
        b.getInstallStep().dependOn(&install.step);
    }
}

const programs = [_]Program{
    .{ .name = "pure-ftpd", .files = &.{
        "src/main.c",
        "src/altlog.c",
        "src/alt_arc4random.c",
        "src/bonjour.c",
        "src/bsd-glob.c",
        "src/bsd-realpath.c",
        "src/bsd-getopt_long.c",
        "src/caps.c",
        "src/crypto.c",
        "src/daemons.c",
        "src/diraliases.c",
        "src/dynamic.c",
        "src/fakesnprintf.c",
        "src/fakechroot.c",
        "src/ftp_parser.c",
        "src/ftpd.c",
        "src/ftpwho-update.c",
        "src/ftpwho-read.c",
        "src/getloadavg.c",
        "src/ipstack.c",
        "src/log_unix.c",
        "src/log_mysql.c",
        "src/log_pgsql.c",
        "src/log_pam.c",
        "src/log_ldap.c",
        "src/log_puredb.c",
        "src/log_extauth.c",
        "src/ls.c",
        "src/mysnprintf.c",
        "src/parser.c",
        "src/privsep.c",
        "src/quotas.c",
        "src/safe_rw.c",
        "src/simpleconf.c",
        "src/tls_extcert.c",
        "src/tls.c",
        "src/upload-pipe.c",
        "src/utils.c",
        "puredb/src/puredb_read.c",
    } },
    .{ .name = "pure-authd", .files = &.{
        "src/bsd-getopt_long.c",
        "src/fakesnprintf.c",
        "src/mysnprintf.c",
        "src/pure-authd.c",
        "src/safe_rw.c",
    } },
    .{ .name = "pure-certd", .files = &.{
        "src/bsd-getopt_long.c",
        "src/fakesnprintf.c",
        "src/mysnprintf.c",
        "src/pure-certd.c",
        "src/safe_rw.c",
    } },
    .{ .name = "pure-ftpwho", .files = &.{
        "src/bsd-getopt_long.c",
        "src/fakesnprintf.c",
        "src/ipstack.c",
        "src/mysnprintf.c",
        "src/pure-ftpwho.c",
    } },
    .{ .name = "pure-mrtginfo", .files = &.{
        "src/daemons.c",
        "src/fakesnprintf.c",
        "src/pure-mrtginfo.c",
        "src/mysnprintf.c",
    } },
    .{ .name = "pure-quotacheck", .files = &.{
        "src/bsd-getopt_long.c",
        "src/fakesnprintf.c",
        "src/mysnprintf.c",
        "src/pure-quotacheck.c",
        "src/safe_rw.c",
    } },
    .{ .name = "pure-uploadscript", .files = &.{
        "src/bsd-getopt_long.c",
        "src/fakesnprintf.c",
        "src/mysnprintf.c",
        "src/pure-uploadscript.c",
        "src/safe_rw.c",
    } },
    .{ .name = "pure-statsdecode", .sbin = false, .files = &.{
        "src/fakesnprintf.c",
        "src/mysnprintf.c",
        "src/pure-statsdecode.c",
    } },
    .{ .name = "pure-pw", .sbin = false, .files = &.{
        "src/alt_arc4random.c",
        "src/bsd-getopt_long.c",
        "src/fakesnprintf.c",
        "src/mysnprintf.c",
        "src/pure-pw.c",
        "src/safe_rw.c",
        "src/utils.c",
        "puredb/src/puredb_write.c",
    } },
    .{ .name = "pure-pwconvert", .sbin = false, .files = &.{
        "src/fakesnprintf.c",
        "src/mysnprintf.c",
        "src/pure-pwconvert.c",
    } },
};
