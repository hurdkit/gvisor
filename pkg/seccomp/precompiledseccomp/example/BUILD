load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "example",
    srcs = ["example.go"],
    importpath = "gvisor.dev/gvisor/pkg/seccomp/precompiledseccomp/example",
    visibility = [
        "//pkg/seccomp/precompiledseccomp/example:__subpackages__",
    ],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/seccomp",
        "//pkg/seccomp/precompiledseccomp",
    ],
)
