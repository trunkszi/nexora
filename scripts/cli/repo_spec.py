"""Build and verification policy for Nexora."""

from .engine_contract import RepoSpec
from .verify_hooks import nexora_verify_hook

__all__ = ("REPO_SPEC",)

REPO_SPEC: RepoSpec = RepoSpec(
    name="nexora",
    description="C++26 Sans-IO protocols and Proactor networking",
    cmake_options={
        "tests": "NEXORA_BUILD_TESTS",
        "bench": "NEXORA_BUILD_BENCHES",
        "tools": "NEXORA_BUILD_TOOLS",
    },
    sanitizer_cache_var="NEXORA_ENABLE_SANITIZERS",
    toolchain_cache_var="NEXORA_TOOLCHAIN_NAME",
    supports_relwithdebinfo=False,
    tool_env_overrides={
        "clang-tidy": ("NEXORA_CLANG_TIDY_BIN",),
        "clang-format": ("NEXORA_CLANG_FORMAT_BIN",),
        "toolchain_root": ("NEXORA_TOOLCHAIN_ROOT",),
    },
    format_roots=("include", "src", "tests", "benches", "examples"),
    doc_default_paths=("README.md", "README.zh-CN.md"),
    verify_hook=nexora_verify_hook,
)
