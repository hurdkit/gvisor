load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "eventfd",
    srcs = [
        "eventfd_create_linux.go",
        "eventfd_create_hurd.go",
        "eventfd.go",
        "eventfd_unsafe.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/eventfd",
    visibility = [
        "//:sandbox",
        "//cloud/cluster/node/network/client/go:__pkg__",
    ],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/hostarch",
        "//pkg/rawfile",
        "//pkg/safecopy",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "eventfd_test",
    srcs = ["eventfd_test.go"],
    embed = [":eventfd"],
)
