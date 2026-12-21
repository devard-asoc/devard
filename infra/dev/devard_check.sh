#!/bin/bash
# Run Devard's development checks on a private copy of the current local commit.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
repo=$PWD
case "${1-}" in
    "") mode=full ;;
    --tests-only) mode=tests ;;
    --demo) mode=demo ;;
    *) echo 'Usage: git devard-check [--tests-only|--demo]' >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || exit 2

sha=$(git rev-parse --verify 'HEAD^{commit}')
tmp=$(mktemp -d /tmp/devard-check.XXXXXXXX)
pg="$repo/.local/postgres/bin"
py="$repo/.venv/bin/python"
node="$repo/.local/node-v22.23.3-darwin-arm64/bin"
export PATH="$node:$pg:/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin"
# Do not pass operator tokens, cloud profiles or a database address to any test.
isolated() {
    env -i PATH="$PATH" HOME="$tmp/home" TMPDIR="$tmp" PYTHONDONTWRITEBYTECODE=1 \
        POSTGRES_HOST="$tmp" POSTGRES_PORT=5432 POSTGRES_DB=devard_test \
        POSTGRES_USER=devard_test POSTGRES_PASSWORD= "$@"
}

cleanup() {
    rc=$?
    trap - EXIT INT TERM HUP
    if [[ -e "$tmp/db/postmaster.pid" ]]; then
        if ! isolated pg_ctl -D "$tmp/db" -m fast -w stop >/dev/null; then
            echo "Не удалось остановить временную БД. Каталог сохранён в $tmp" >&2
            exit 2
        fi
    fi
    rm -rf -- "$tmp"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

mkdir -p "$tmp/home" "$tmp/src" "$repo/.local/devard-check"
log="$repo/.local/devard-check/$(date +%Y%m%d-%H%M%S)-${sha:0:10}-$mode-${tmp##*.}.log"
(set -C; : > "$log")
echo "Журнал проверки  $log"
echo "Devard · $sha · $mode" | tee -a "$log"
if [[ -n $(git status --porcelain --untracked-files=normal) ]]; then
    echo 'В проверку входят только файлы коммита HEAD. Локальные правки пропущены.' | tee -a "$log"
fi
git archive --format=tar "$sha" | tar -xf - -C "$tmp/src"
cd "$tmp/src"
for path in apps/api/manage.py tests/integration/test_gitlab_credentials.py apps/web/package.json; do
    [[ -f $path ]] || { echo "В коммите Devard отсутствует $path" >&2; exit 2; }
done

# Run independent checks even if another check found an error.
failed=0
step() {
    echo
    echo "▶ $1"
    shift
    if ! isolated "$@"; then
        echo '✗ Этап завершился с ошибкой'
        failed=1
    fi
}

checks() {
    echo 'Подготовка изолированной тестовой БД'
    isolated initdb -D "$tmp/db" --username=devard_test --no-sync --no-locale -E UTF8 \
        --auth-local=trust --auth-host=reject >/dev/null || return 2
    isolated pg_ctl -D "$tmp/db" -l "$tmp/postgres.log" -w start \
        -o "-F -k $tmp -h '' -p 5432 -c unix_socket_permissions=0700" >/dev/null || return 2
    if [[ $mode == demo ]]; then
        local scanner="$repo/.local/devard-demo-semgrep/bin/semgrep"
        [[ -x $scanner ]] || { echo 'Нет локального Semgrep для демо. См. CONTRIBUTING.md.'; return 2; }
        echo 'Учебный проект Devard · Git на этом компьютере · Semgrep OSS'
        isolated DEVARD_DEMO_SEMGREP="$scanner" DEVARD_DEMO_SHA="$sha" \
            "$py" -m pytest -q -s -p no:cacheprovider --tb=short tests/integration/git_demo.py || return 1
        [[ -s "$tmp/demo.json" ]] || { echo 'Нет итогового отчёта'; return 1; }
        install -m 600 "$tmp/demo.json" "${log%.log}.json" || return 2
        echo "Отчёт  ${log%.log}.json"
        return 0
    fi
    step 'Зависимости Python и uv.lock' UV_PROJECT_ENVIRONMENT="$repo/.venv" \
        uv sync --check --locked --offline
    if [[ $mode == full ]]; then
        step 'Правила безопасного кода Python · Ruff' "$repo/.venv/bin/ruff" check \
            --isolated --no-cache --target-version py312 --output-format concise \
            --select S102,S103,S108,S301,S307,S324,S501,S502,S503,S504,S505,S506,S507,S701,S702,S704 \
            apps/api services scanners infra integrations
    else
        echo 'Тестовый режим. Анализ исходного кода отключён.'
    fi
    step 'Схемы и контракты API' "$py" tests/integration/check_design.py
    step 'Архивы, запросы, параметры защиты, раннеры и Git' "$py" -m pytest \
        -q -p no:cacheprovider --tb=short --disable-warnings \
        tests/unit/test_{archive,body_limit,request_bodies,storage,production_settings}.py \
        tests/unit/test_{runner_identity_config,runner_private_umask,runner_registration}.py \
        tests/unit/test_{git_fetch,gitlab_credential_size}.py
    step 'Права, вход, изоляция проектов, GitLab и раннеры' "$py" -m pytest \
        -q -p no:cacheprovider --tb=short --disable-warnings \
        tests/integration/test_{authorization,production_password_login,oidc,ci_oidc}.py \
        tests/integration/test_{gitlab_import,gitlab_credentials,repositories,runner_identities}.py
    ln -s "$repo/apps/web/node_modules" apps/web/node_modules || return 2
    cd apps/web || return 2
    step 'Веб-интерфейс и обработка ошибок API' ./node_modules/.bin/vitest run --no-cache
    echo
    if [[ $failed == 0 ]]; then
        echo "Этапы выполнены · $mode · ${sha:0:10}"
    else
        echo "Есть ошибки · $mode · ${sha:0:10}"
        return 1
    fi
}
checks 2>&1 | tee -a "$log"
echo "Журнал проверки  $log"
