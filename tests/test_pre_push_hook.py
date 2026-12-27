# ruff: noqa: S603, S607
# These tests run the real `git` and `sh` programs with fixed arguments, on purpose.
"""The local pre-push hook: a direct push to master or main is refused on this laptop.

GitHub does not enforce branch rules on a private repository on a free plan (decision
0011), so this hook is the safety net until the repository goes public. Every test uses a
throw-away repository and a throw-away remote, and an empty git configuration, so the
developer's own settings cannot change the result.
"""

import os
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOOKS = ROOT / "scripts" / "hooks"
HOOK = HOOKS / "pre-push"
INSTALLER = ROOT / "scripts" / "install-hooks.sh"

ZERO = "0" * 40


def clean_env(home: Path) -> dict[str, str]:
    """An environment where the developer's own git settings cannot leak in."""
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }


def run(args, cwd, env, stdin=None):
    return subprocess.run(
        args, cwd=cwd, env=env, input=stdin, capture_output=True, text=True, check=False
    )


@pytest.fixture
def env(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    return clean_env(home)


@pytest.fixture
def remote(tmp_path, env):
    path = tmp_path / "remote.git"
    run(["git", "init", "--bare", "-q", str(path)], tmp_path, env)
    return path


@pytest.fixture
def work(tmp_path, env, remote):
    """A clone with one commit and the real hook switched on."""
    path = tmp_path / "work"
    run(["git", "init", "-q", "-b", "master", str(path)], tmp_path, env)
    run(["git", "remote", "add", "origin", str(remote)], path, env)
    (path / "file.txt").write_text("hello\n")
    run(["git", "add", "file.txt"], path, env)
    run(["git", "commit", "-q", "-m", "first"], path, env)
    run(["git", "config", "core.hooksPath", str(HOOKS)], path, env)
    return path


def remote_branches(remote, env):
    out = run(["git", "for-each-ref", "--format=%(refname)"], remote, env).stdout
    return set(out.split())


# --- the files exist and can run ---------------------------------------------------------


def test_the_hook_file_exists_and_is_a_shell_script():
    assert HOOK.is_file(), "scripts/hooks/pre-push is missing"
    assert HOOK.read_text().startswith("#!/bin/sh\n")


def test_the_hook_can_be_run_by_git():
    assert HOOK.stat().st_mode & stat.S_IXUSR, "the hook must be executable"


# --- the hook itself, fed the lines git sends it -----------------------------------------


@pytest.mark.parametrize("branch", ["master", "main"])
def test_a_push_to_a_protected_branch_is_refused(branch, env, tmp_path):
    line = f"refs/heads/work {'a' * 40} refs/heads/{branch} {ZERO}\n"
    result = run([str(HOOK), "origin", "url"], tmp_path, env, stdin=line)
    assert result.returncode == 1


def test_deleting_a_protected_branch_is_refused(env, tmp_path):
    line = f"(delete) {ZERO} refs/heads/master {'a' * 40}\n"
    assert run([str(HOOK), "origin", "url"], tmp_path, env, stdin=line).returncode == 1


@pytest.mark.parametrize(
    "remote_ref",
    [
        "refs/heads/add-feature",
        "refs/heads/feature/master",
        "refs/heads/master-fix",
        "refs/heads/mainline",
        "refs/tags/master",
        "refs/tags/v1.0.0",
    ],
)
def test_other_names_are_allowed(remote_ref, env, tmp_path):
    line = f"refs/heads/work {'a' * 40} {remote_ref} {ZERO}\n"
    assert run([str(HOOK), "origin", "url"], tmp_path, env, stdin=line).returncode == 0


def test_the_remote_name_decides_not_the_local_name(env, tmp_path):
    """Pushing local master to a feature branch is fine. That is not touching remote master."""
    line = f"refs/heads/master {'a' * 40} refs/heads/feature {ZERO}\n"
    assert run([str(HOOK), "origin", "url"], tmp_path, env, stdin=line).returncode == 0


def test_one_protected_ref_among_many_refuses_the_whole_push(env, tmp_path):
    lines = (
        f"refs/heads/a {'a' * 40} refs/heads/a {ZERO}\n"
        f"refs/heads/b {'b' * 40} refs/heads/master {ZERO}\n"
        f"refs/heads/c {'c' * 40} refs/heads/c {ZERO}\n"
    )
    assert run([str(HOOK), "origin", "url"], tmp_path, env, stdin=lines).returncode == 1


def test_a_push_with_no_refs_is_allowed(env, tmp_path):
    assert run([str(HOOK), "origin", "url"], tmp_path, env, stdin="").returncode == 0


def test_the_refusal_tells_the_developer_what_to_do_instead(env, tmp_path):
    line = f"refs/heads/work {'a' * 40} refs/heads/master {ZERO}\n"
    result = run([str(HOOK), "origin", "url"], tmp_path, env, stdin=line)
    message = result.stderr
    assert "master" in message
    assert "pull request" in message
    assert "git switch -c" in message
    assert result.stdout == "", "the explanation goes to stderr, not stdout"


# --- with real git, a real remote and the hook switched on -------------------------------


def test_git_push_to_master_is_stopped_and_the_remote_is_untouched(work, remote, env):
    result = run(["git", "push", "origin", "HEAD:master"], work, env)
    assert result.returncode != 0
    assert "pull request" in result.stderr
    assert remote_branches(remote, env) == set()


def test_git_push_to_main_is_stopped(work, remote, env):
    result = run(["git", "push", "origin", "HEAD:main"], work, env)
    assert result.returncode != 0
    assert remote_branches(remote, env) == set()


def test_git_push_of_a_feature_branch_works(work, remote, env):
    run(["git", "switch", "-q", "-c", "add-feature"], work, env)
    result = run(["git", "push", "-u", "origin", "add-feature"], work, env)
    assert result.returncode == 0, result.stderr
    assert remote_branches(remote, env) == {"refs/heads/add-feature"}


def test_git_push_of_a_tag_works(work, remote, env):
    run(["git", "tag", "v0.1.0"], work, env)
    result = run(["git", "push", "origin", "v0.1.0"], work, env)
    assert result.returncode == 0, result.stderr
    assert remote_branches(remote, env) == {"refs/tags/v0.1.0"}


def test_git_push_deleting_a_feature_branch_works(work, remote, env):
    run(["git", "push", "origin", "HEAD:refs/heads/old-feature"], work, env)
    result = run(["git", "push", "origin", "--delete", "old-feature"], work, env)
    assert result.returncode == 0, result.stderr
    assert remote_branches(remote, env) == set()


# --- the installer -----------------------------------------------------------------------


def make_repo_with_scripts(tmp_path, env):
    """A fresh repository holding a copy of our scripts, like a new clone of the project."""
    path = tmp_path / "clone"
    path.mkdir()
    run(["git", "init", "-q", "-b", "master"], path, env)
    scripts = path / "scripts"
    (scripts / "hooks").mkdir(parents=True)
    (scripts / "install-hooks.sh").write_bytes(INSTALLER.read_bytes())
    (scripts / "hooks" / "pre-push").write_bytes(HOOK.read_bytes())
    return path


def test_the_installer_exists():
    assert INSTALLER.is_file(), "scripts/install-hooks.sh is missing"
    assert INSTALLER.read_text().startswith("#!/bin/sh\n")


def test_the_installer_switches_the_hooks_on(tmp_path, env):
    repo = make_repo_with_scripts(tmp_path, env)
    result = run(["sh", "scripts/install-hooks.sh"], repo, env)
    assert result.returncode == 0, result.stderr
    configured = run(["git", "config", "--get", "core.hooksPath"], repo, env).stdout.strip()
    assert configured == "scripts/hooks"


def test_the_installer_makes_the_hook_executable(tmp_path, env):
    repo = make_repo_with_scripts(tmp_path, env)
    hook = repo / "scripts" / "hooks" / "pre-push"
    hook.chmod(0o644)
    run(["sh", "scripts/install-hooks.sh"], repo, env)
    assert hook.stat().st_mode & stat.S_IXUSR


def test_the_installer_can_run_twice(tmp_path, env):
    repo = make_repo_with_scripts(tmp_path, env)
    assert run(["sh", "scripts/install-hooks.sh"], repo, env).returncode == 0
    assert run(["sh", "scripts/install-hooks.sh"], repo, env).returncode == 0


def test_the_installer_works_from_any_folder_inside_the_repo(tmp_path, env):
    repo = make_repo_with_scripts(tmp_path, env)
    inner = repo / "scripts" / "hooks"
    result = run(["sh", str(repo / "scripts" / "install-hooks.sh")], inner, env)
    assert result.returncode == 0, result.stderr
    assert run(["git", "config", "--get", "core.hooksPath"], repo, env).stdout.strip() == (
        "scripts/hooks"
    )


def test_the_installer_says_what_it_did(tmp_path, env):
    repo = make_repo_with_scripts(tmp_path, env)
    result = run(["sh", "scripts/install-hooks.sh"], repo, env)
    assert "master" in result.stdout
    assert "pre-push" in result.stdout


def test_the_installer_outside_a_repository_fails_clearly(tmp_path, env):
    lonely = tmp_path / "lonely"
    (lonely / "scripts").mkdir(parents=True)
    (lonely / "scripts" / "install-hooks.sh").write_bytes(INSTALLER.read_bytes())
    result = run(["sh", "scripts/install-hooks.sh"], lonely, env)
    assert result.returncode != 0
    assert "git" in result.stderr.lower()


def test_after_installing_a_push_to_master_is_stopped(tmp_path, env, remote):
    """The whole path a new contributor follows: clone, install, try to push to master."""
    repo = make_repo_with_scripts(tmp_path, env)
    run(["git", "remote", "add", "origin", str(remote)], repo, env)
    (repo / "file.txt").write_text("hello\n")
    run(["git", "add", "."], repo, env)
    run(["git", "commit", "-q", "-m", "first"], repo, env)
    run(["sh", "scripts/install-hooks.sh"], repo, env)
    result = run(["git", "push", "origin", "HEAD:master"], repo, env)
    assert result.returncode != 0
    assert remote_branches(remote, env) == set()
