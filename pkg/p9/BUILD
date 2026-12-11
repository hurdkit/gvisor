load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    default_visibility = ["//visibility:public"],
    licenses = ["notice"],
)

go_library(
    name = "p9",
    srcs = [
        "p9.go",
    ],
    deps = [
        "//pkg/abi/linux",
        "//pkg/hostunix:hostunix",
    ],
)

go_test(
    name = "p9_test",
    size = "small",
    srcs = ["p9_test.go"],
    embed = [":p9"],
)
