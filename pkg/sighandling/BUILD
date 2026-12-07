load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "sighandling",
    srcs = [
        "sighandling_hurd_impl.go",
        "sighandling.go",
        "sighandling_darwin.go",
        "sighandling_linux_unsafe.go",
        "sighandling_signal_hurd.go",
        "sighandling_signal_linux.go",
        "sighandling_signal_other.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/sighandling",
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/abi/linux",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
