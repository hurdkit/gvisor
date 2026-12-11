load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "hosttid",
    srcs = [
        "hosttid.go",
        "hosttid_amd64.tmpl.s",
        "hosttid_arm64.tmpl.s",
        "hosttid_hurd_amd64.tmpl.s",
    ],
    visibility = ["//visibility:public"],
)

go_test(
    name = "hosttid_test",
    size = "small",
    srcs = [
        "hosttid_test.go",
    ],
    embed = [":hosttid"],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/sync",
    ],
)

go_test(
    name = "hosttid_net_test",
    size = "small",
    srcs = [
        "hosttid_net_test.go",
        "hosttid_test.go",
    ],
    embed = [":hosttid"],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/sync",
    ],
)
