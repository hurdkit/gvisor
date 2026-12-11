load("//tools:defs.bzl", "go_binary", "go_test")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_test(
    name = "safemount_test",
    size = "small",
    srcs = [
        "safemount_test_hurd_test.go",
        "safemount_test_linux_test.go",
    ],
    data = [":safemount_runner"],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/test/testutil",
    ],
)

go_binary(
    name = "safemount_runner",
    srcs = ["safemount_runner.go"],
    deps = [
        "//runsc/specutils",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
