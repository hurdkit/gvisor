load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "stopfd",
    srcs = [
        "stopfd_hurd.go",
        "stopfd.go",
    ],
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/hostunix:hostunix",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
