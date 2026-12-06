load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "machtrap",
    srcs = ["machtrap.go"],
    importpath = "gvisor.dev/gvisor/pkg/sentry/platform/machtrap",
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/abi/linux",
        "//pkg/context",
        "//pkg/hostarch",
        "//pkg/hostunix:hostunix",
        "//pkg/sentry/arch",
        "//pkg/sentry/platform",
    ],
)
