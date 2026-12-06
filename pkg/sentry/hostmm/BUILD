load("//tools:defs.bzl", "go_library")

package(
    default_applicable_licenses = ["//:license"],
    licenses = ["notice"],
)

go_library(
    name = "hostmm",
    srcs = [
        "membarrier_hurd.go",
        "hostmm_hurd.go",
        "cgroup_hurd.go",
        "cgroup.go",
        "hostmm.go",
        "membarrier.go",
    ],
    importpath = "gvisor.dev/gvisor/pkg/sentry/hostmm",
    visibility = ["//pkg/sentry:internal"],
    deps = [
        "//pkg/hostunix:hostunix",
        "//pkg/abi/linux",
        "//pkg/eventfd",
        "//pkg/hostarch",
        "//pkg/log",
        "@org_golang_x_sys//unix:go_default_library",
    ],
)
