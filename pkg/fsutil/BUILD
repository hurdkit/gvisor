load("//tools:defs.bzl", "go_library")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_library(
    name = "fsutil",
    srcs = [
        "fsutil_statat_hurd.go",
        "fsutil_hurd_unsafe.go",
        "fsutil.go",
        "fsutil_amd64_unsafe.go",
        "fsutil_arm64_unsafe.go",
        "fsutil_unsafe.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/fsutil",
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/syserr",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
