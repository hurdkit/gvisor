load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "linuxerr",
    srcs = [
        "internal.go",
        "linuxerr.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/errors/linuxerr",
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/abi/linux/errno",
        "//pkg/errors",
    ],
)

go_test(
    name = "linuxerr_test",
    srcs = ["linuxerr_test.go"],
    deps = [
        ":linuxerr",
        "//pkg/abi/linux/errno",
        "//pkg/errors",
        "//pkg/syserr:syserr",
        "//pkg/hostunix:hostunix",
    ],
)
