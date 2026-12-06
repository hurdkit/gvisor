load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "hostsyscall",
    srcs = [
        "hostsyscall_hurd.go",
        "hostsyscall.go",
        "hostsyscall_amd64.s",
        "hostsyscall_arm64.s",
    ],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/hostunix:hostunix",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
