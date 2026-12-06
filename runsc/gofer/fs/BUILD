load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "fs",
    srcs = [
        "lisafs.go",
    ],
    visibility = ["//runsc:__subpackages__"],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/abi/linux",
        "//pkg/atomicbitops",
        "//pkg/cleanup",
        "//pkg/fd",
        "//pkg/fsutil",
        "//pkg/lisafs",
        "//pkg/log",
        "//pkg/marshal/primitive",
        "//runsc/config",
    ],
)

go_test(
    name = "groups_test",
    size = "small",
    srcs = ["groups_test.go"],
    embed = [":fs"],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/lisafs",
    ],
)
