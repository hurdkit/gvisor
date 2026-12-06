load("//tools:defs.bzl", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_test(
    name = "safecopy_x_test",
    srcs = [
        "safecopy_amd64_test.go",
        "safecopy_arm64_test.go",
    ],
    nogo = False,
    tags = ["not_run:arm"],
    deps = [
        "//pkg/cpuid",
        "//pkg/safecopy",
        "//pkg/sentry/arch/fpu",
    ],
)
