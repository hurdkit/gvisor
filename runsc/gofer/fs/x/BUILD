load("//tools:defs.bzl", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_test(
    name = "lisafs_test",
    size = "small",
    srcs = ["lisafs_test.go"],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/lisafs",
        "//pkg/lisafs/testsuite",
        "//pkg/log",
        "//pkg/unet",
        "//runsc/config",
        "//runsc/gofer/fs",
    ],
)
