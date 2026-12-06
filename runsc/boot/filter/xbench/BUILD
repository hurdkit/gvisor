load("//test/secbench:defs.bzl", "secbench_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

secbench_test(
    name = "filter_bench_test",
    srcs = ["filter_bench_test.go"],
    features = ["no_default_linker_script"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/seccomp",
        "//pkg/sentry/devices/nvproxy/nvconf",
        "//pkg/sentry/platform/kvm",
        "//pkg/sentry/platform/systrap",
        "//runsc/boot/filter",
        "//runsc/boot/filter/config",
        "//test/secbench",
        "//test/secbench/secbenchdef",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
