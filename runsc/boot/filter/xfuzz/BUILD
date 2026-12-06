load("//tools:defs.bzl", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_test(
    name = "filter_fuzz_test",
    srcs = ["filter_fuzz_test.go"],
    deps = [
        "//pkg/seccomp",
        "//pkg/sentry/platform/systrap",
        "//runsc/boot/filter/config",
        "//test/secfuzz",
    ],
)
