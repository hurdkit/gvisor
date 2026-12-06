load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "hurd",
    srcs = ["hurd.go"],
    importpath = "gvisor.dev/gvisor/pkg/sentry/platform/hurd",
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/hostarch",
        "//pkg/sentry/platform",
    ],
)
