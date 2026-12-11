load("//tools:defs.bzl", "default_platform", "go_library", "go_test", "most_shards", "platforms")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "container",
    srcs = [
        "gofercreds_hurd.go",
        "gofercreds_linux.go",
        "idmapped_hurd.go",
        "idmapped_linux.go",
        "container.go",
        "devices.go",
        "gofer_to_host_rpc.go",
        "null_netns.go",
        "state_file.go",
        "status.go",
    ],
    visibility = [
        "//runsc:__subpackages__",
        "//test:__subpackages__",
    ],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/abi/linux",
        "//pkg/abi/nvgpu",
        "//pkg/cleanup",
        "//pkg/log",
        "//pkg/sentry/control/controlapi",
        "//pkg/sentry/hostmm",
        "//pkg/sentry/platform/platformdesc",
        "//pkg/sighandling",
        "//pkg/sync",
        "//pkg/unet",
        "//pkg/urpc",
        "//runsc/boot/sentryapi",
        "//runsc/cgroup",
        "//runsc/cmd/sandboxsetup",
        "//runsc/config",
        "//runsc/console",
        "//runsc/donation",
        "//runsc/hostsettings",
        "//runsc/profile",
        "//runsc/sandbox",
        "//runsc/specutils",
        "//runsc/starttime",
        "@com_github_gofrs_flock//:go_default_library",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "container_test",
    size = "large",
    srcs = [
        "console_test.go",
        "pty_hurd_test.go",
        "pty_linux_test.go",
        "container_save_restore_test.go",
        "container_test.go",
        "devices_test.go",
        "fscheckpoint_cordon_test.go",
        "metric_server_test.go",
        "multi_container_save_restore_test.go",
        "multi_container_test.go",
        "shared_volume_test.go",
        "trace_test.go",
    ],
    # Only run the default platform for the tsan test, which should
    # be compatible. For non-tsan builds, run all platforms.
    args = select({
        "//conditions:default": [
            "--test_platforms=%s" % ",".join([p for (p, tags) in platforms.items() if "manual" not in tags]) or default_platform,
        ],
        "//tools:gotsan": [
            "--test_platforms=%s" % default_platform,
        ],
    }),
    data = [
        "//:release",
        "//test/cmd/test_app",
    ],
    embed = [":container"],
    shard_count = most_shards,
    tags = ["requires-kvm"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/cleanup",
        "//pkg/cpuid",
        "//pkg/hostos",
        "//pkg/hostunix:hostunix",
        "//pkg/log",
        "//pkg/seccheck/scsdk",
        "//pkg/sentry/control/controlapi",
        "//pkg/sentry/fscheckpoint",
        "//pkg/sentry/fscheckpoint:fscheckpoint_proto_go_proto",
        "//pkg/sentry/fsimpl/erofs",
        "//pkg/sentry/kernel/auth",
        "//pkg/sentry/limits",
        "//pkg/sentry/platform/platformdesc",
        "//pkg/sentry/seccheck",
        "//pkg/sentry/seccheck/points:points_go_proto",
        "//pkg/sentry/seccheck/sinks/remote/test",
        "//pkg/sentry/state/checkpointfiles",
        "//pkg/state",
        "//pkg/state/statefile",
        "//pkg/sync",
        "//pkg/test/testutil",
        "//pkg/unet",
        "//runsc/boot/procfs",
        "//runsc/boot/sentryapi",
        "//runsc/cgroup",
        "//runsc/config",
        "//runsc/flag",
        "//runsc/sandbox",
        "//runsc/specutils",
        "//test/metricclient",
        "@com_github_cenkalti_backoff//:go_default_library",
        "@com_github_creack_pty//:go_default_library",
        "@com_github_google_go_cmp//cmp:go_default_library",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@org_golang_google_grpc//:go_default_library",
        "@org_golang_google_protobuf//proto:go_default_library",
        "@org_golang_google_protobuf//types/known/emptypb:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "destroy_test",
    srcs = ["destroy_test.go"],
    embed = [":container"],
    deps = [
        "//runsc/boot/sentryapi",
        "//runsc/specutils",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
    ],
)

go_test(
    name = "fscheckpoint_compat_test",
    size = "large",
    srcs = [
        "container_test.go",
        "fscheckpoint_compat_test.go",
        "multi_container_test.go",
    ],
    args = [
        "--test_platforms=%s" % default_platform,
    ],
    data = [
        "//:release",
        "//test/cmd/test_app",
    ],
    embed = [":container"],
    tags = [
        "manual",
        "notap",
        "requires-kvm",
    ],
    deps = [
        "//pkg/abi/linux",
        "//pkg/cleanup",
        "//pkg/hostos",
        "//pkg/log",
        "//pkg/sentry/control/controlapi",
        "//pkg/sentry/fscheckpoint",
        "//pkg/sentry/fscheckpoint:fscheckpoint_proto_go_proto",
        "//pkg/sentry/fsimpl/erofs",
        "//pkg/sentry/kernel/auth",
        "//pkg/sentry/platform/platformdesc",
        "//pkg/sentry/state/checkpointfiles",
        "//pkg/state/statefile",
        "//pkg/sync",
        "//pkg/test/testutil",
        "//runsc/boot/sentryapi",
        "//runsc/cgroup",
        "//runsc/config",
        "//runsc/flag",
        "//runsc/sandbox",
        "//runsc/specutils",
        "@com_github_cenkalti_backoff//:go_default_library",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
        "@org_golang_google_protobuf//proto:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "gofer_env_test",
    srcs = ["gofer_env_test.go"],
    embed = [":container"],
    deps = ["//runsc/config"],
)

go_test(
    name = "gofer_maxprocs_test",
    srcs = ["gofer_maxprocs_test.go"],
    embed = [":container"],
    deps = [
        "//runsc/cgroup",
        "//runsc/sandbox",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
    ],
)

go_test(
    name = "modify_test",
    srcs = ["modify_test.go"],
    embed = [":container"],
    deps = [
        "//runsc/sandbox",
        "//runsc/specutils",
        "@com_github_opencontainers_runtime_spec//specs-go:go_default_library",
    ],
)
