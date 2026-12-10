load("//tools:defs.bzl", "go_library", "go_test")

package(default_applicable_licenses = ["//:license"])

licenses(["notice"])

go_library(
    name = "flipcall",
    srcs = [
        "packet_window_seals_hurd.go",
        "packet_window_seals_linux.go",
        "futex_hurd.go",
        "ctrl_futex.go",
        "flipcall.go",
        "flipcall_unsafe.go",
        "futex_linux.go",
        "io.go",
        "packet_window.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/flipcall",
    visibility = ["//visibility:public"],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/abi/linux",
        "//pkg/atomicbitops",
        "//pkg/log",
        "//pkg/memutil",
        "//pkg/sync",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)

go_test(
    name = "flipcall_test",
    size = "small",
    srcs = [
        "flipcall_example_test.go",
        "flipcall_test.go",
        "flipcall_wake_hurd_test.go",
    ],
    embed = [":flipcall"],
    deps = [
        "//pkg/fdchannel",
        "//pkg/hostunix:hostunix",
        "//pkg/sync",
    ],
)
