load("//tools:defs.bzl", "go_library", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "safecopy",
    srcs = [
        "atomic_amd64.s",
        "atomic_arm64.s",
        "memclr_amd64.s",
        "memclr_arm64.s",
        "memcpy_amd64.s",
        "memcpy_arm64.s",
        "safecopy.go",
        "safecopy_amd64_unsafe.go",
        "safecopy_hurd.go",
        "safecopy_arm64.go",
        "safecopy_unsafe.go",
        "sighandler_amd64.s",
        "sighandler_arm64.s",
        "sighandler_hurd_amd64.s",
        "xrstor_amd64.s",
    ],
    visibility = ["//:sandbox"],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/errors",
        "//pkg/errors/linuxerr",
        "//pkg/sighandling",
        "@org_golang_x_sys//cpu:go_default_library",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "safecopy_test",
    srcs = [
        "memclr_amd64_test.go",
        "memclr_arm64_test.go",
        "safecopy_test.go",
    ],
    embed = [":safecopy"],
    deps = [
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
