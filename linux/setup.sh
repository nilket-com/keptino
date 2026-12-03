#!/bin/bash
set -Eeuo pipefail
umask 077

trap 'printf "Keptino setup failed at line %s. Fix the error above and rerun setup.\n" "$LINENO" >&2' ERR

# Resolve assets and Cargo.toml relative to this script, regardless of the caller's cwd.
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

if (( EUID == 0 )); then
    printf "Run setup as your normal user; sudo is used only to install packages.\n" >&2
    exit 1
fi

# Remote storage for vault sync, as profiles (ADR 0088). A built-in profile is
# named for its provider and keeps <provider>.cred, encrypted by systemd-creds
# --user --name=<provider>. An added profile NAME keeps storage-NAME.cred under
# the name storage-NAME, its plaintext the provider's name and a NUL before the
# provider's fields. The profile vaults without switches of their own sync with
# is named in ~/.config/keptino/storage-provider (identifier plus newline); an
# absent file means Backblaze. The app switches profiles on and off per vault.
#   backblaze: bucket, region, application key ID, key     (4 NUL-separated fields;
#              the S3-compatible API, ADR 0085)
#   aws:       bucket, region, access key ID, secret        (4 NUL-separated fields)
#   gcs:       bucket, location, HMAC access ID, HMAC secret
#   r2:        bucket, account ID (32 hex), access key ID, secret
providers=(backblaze aws gcs r2 s3)
provider_file_name=storage-provider

usage() {
    printf 'Usage: %s [--reset-backblaze | --restore-pepper | --list-storage\n' "$0"
    printf '        | --configure-storage NAME [--replace-key]\n'
    printf '        | --add-profile NAME PROVIDER [--replace-key]]\n'
    printf 'PROVIDER is one of: backblaze (default), aws, gcs, r2, s3\n'
    printf 'NAME is a provider, or a profile added with --add-profile.\n'
}

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

is_provider() {
    local candidate=$1 provider
    for provider in "${providers[@]}"; do
        [[ $candidate == "$provider" ]] && return 0
    done
    return 1
}

# A name for an added profile: 1 to 32 lowercase letters, digits and hyphens,
# starting with a letter.
valid_profile_name() {
    [[ $1 =~ ^[a-z][a-z0-9-]{0,31}$ ]]
}

# The systemd-creds name, and file stem, of a profile's credential.
credential_name_of() {
    if is_provider "$1"; then
        printf '%s' "$1"
    else
        printf 'storage-%s' "$1"
    fi
}

# Sets profile_provider to the provider of profile $1: its own name for a
# built-in profile, the first field of an added one's credential. Only that
# field is read into the shell; the rest of the plaintext is discarded.
profile_provider() {
    local name=$1 credential
    profile_provider=
    if is_provider "$name"; then
        profile_provider=$name
        return 0
    fi
    credential="$config_dir/storage-$name.cred"
    [[ -e $credential ]] || return 1
    IFS= read -r -d '' profile_provider \
        < <(systemd-creds decrypt --user --name="storage-$name" "$credential" - 2>/dev/null) || return 1
    is_provider "$profile_provider"
}

provider_label() {
    case $1 in
        backblaze) printf 'Backblaze B2' ;;
        aws) printf 'Amazon S3' ;;
        gcs) printf 'Google Cloud Storage' ;;
        r2) printf 'Cloudflare R2' ;;
        s3) printf 'Custom S3' ;;
    esac
}

# How messages name a profile: a built-in one by its provider, an added one
# by the name it was given. Commands, files and --list-storage keep the name.
profile_label() {
    if is_provider "$1"; then provider_label "$1"; else printf '%s' "$1"; fi
}

provider_hint() {
    case $1 in
        backblaze) printf 'Use an application key restricted to the vault bucket, made after May 2020; the master application key cannot use the S3-compatible API. The bucket page shows its S3 endpoint, such as s3.us-west-004.backblazeb2.com.\n' ;;
        aws) printf 'Use an IAM access key pair granted s3:GetObject and s3:PutObject on vault objects and s3:ListBucket on the bucket, so a first unlock can tell a missing vault from denied access.\n' ;;
        gcs) printf 'Use an HMAC key for a service account with Storage Object User (roles/storage.objectUser) on a Standard bucket; enter its location, e.g. us-central1.\n' ;;
        r2) printf 'Use an Object Read & Write API token scoped to a Standard bucket in the default jurisdiction; the account ID is on the R2 overview page.\n' ;;
        s3) printf 'Any store speaking path-style S3 over TLS, such as RustFS or MinIO on your own host: a key pair allowed to get and put objects in the bucket. The endpoint certificate must be trusted by this machine.\n' ;;
    esac
}

# Prompt for one credential field into the named variable. The value only ever
# lives in this shell's memory: it is never passed as an argument to an external
# process and never written to a plaintext file. Non-secret fields are echoed
# and trimmed; secrets are neither. Canceled or empty input aborts without
# changing anything.
ask_echo_supported() {
    if [[ -z ${ask_echo_supported:-} ]]; then
        # -e/--echo has shipped since systemd 231; older releases fall back to hidden input.
        if systemd-ask-password --help 2>/dev/null | grep -q -- '--echo'; then
            ask_echo_supported=yes
        else
            ask_echo_supported=no
        fi
    fi
    [[ $ask_echo_supported == yes ]]
}

ask_field() {
    local -n __ask_target=$1
    local __ask_prompt=$2 __ask_echo=${3:-no} __ask_empty=${4:-} __ask_value
    local -a __ask_opts=(-n)
    if [[ $__ask_echo == yes ]] && ask_echo_supported; then
        __ask_opts+=(-e)
    fi
    if ! __ask_value=$(systemd-ask-password "${__ask_opts[@]}" "$__ask_prompt"); then
        fail 'Credential entry canceled; nothing was changed.'
    fi
    if [[ $__ask_echo == yes ]]; then
        __ask_value=${__ask_value#"${__ask_value%%[![:space:]]*}"}
        __ask_value=${__ask_value%"${__ask_value##*[![:space:]]}"}
    fi
    if [[ -z $__ask_value && $__ask_empty != allow_empty ]]; then
        fail "Empty value for '${__ask_prompt%:}'; nothing was changed."
    fi
    __ask_target=$__ask_value
}

# Regions and locations are only ever used to build a hostname, so accept any
# single DNS label rather than a list of known regions that would age badly.
validate_dns_label() {
    local what=$1 value=$2 example=$3
    if [[ ! $value =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; then
        fail "Invalid $what '$value': expected lowercase letters, digits and hyphens, such as $example."
    fi
}

validate_bucket() {
    local provider=$1 bucket=$2 pattern
    case $provider in
        backblaze) pattern='^[a-z0-9][a-z0-9.-]{4,61}[a-z0-9]$' ;;
        aws) pattern='^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$' ;;
        r2)  pattern='^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$' ;;
        gcs) pattern='^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$' ;;
        s3)  pattern='^[a-z0-9._-]{1,222}$' ;;
    esac
    if [[ ! $bucket =~ $pattern || $bucket == *..* || $bucket =~ [^.]{64} ]]; then
        fail "Invalid bucket name for $(provider_label "$provider"). Enter the name of an existing bucket."
    fi
}

# Encrypt stdin as <name>.cred in the temp dir. Nothing in the config dir
# changes until the caller moves the finished file into place.
encrypt_credential() {
    local name=$1
    systemd-creds encrypt --user --name="$name" - "$temp_dir/$name.cred"
    chmod 600 -- "$temp_dir/$name.cred"
}

# Sets location to the region of a Backblaze S3 endpoint, given as the
# bucket page shows it (s3.us-west-004.backblazeb2.com) or as the region.
backblaze_region() {
    local value=${1,,}
    value=${value#https://}
    value=${value%/}
    if [[ $value =~ ^s3\.([a-z0-9-]+)\.backblazeb2\.com$ ]]; then
        value=${BASH_REMATCH[1]}
    elif [[ $value == *[./:]* ]]; then
        fail "Invalid Backblaze B2 endpoint '$1': expected s3.<region>.backblazeb2.com, such as s3.us-west-004.backblazeb2.com."
    fi
    validate_dns_label 'Backblaze B2 region' "$value" 'us-west-004'
    location=$value
}

# Asks for a provider's fields and saves them as the credential named $2,
# default the provider's own name. An added profile passes its provider as $3,
# written before the fields.
provision_object_store() {
    local provider=$1 name=${2:-$1} prefix=${3:-} bucket location key_id secret
    printf 'Provisioning %s credentials...\n' "$(provider_label "$provider")"
    provider_hint "$provider"
    ask_field bucket "Enter bucket name:" yes
    validate_bucket "$provider" "$bucket"
    case $provider in
        aws)
            ask_field location "Enter AWS region (e.g. us-east-1):" yes
            validate_dns_label 'AWS region' "$location" 'us-east-1 or eu-central-1'
            ;;
        gcs)
            ask_field location "Enter bucket location (e.g. us-central1 or us):" yes
            validate_dns_label 'bucket location' "$location" 'us-central1, europe-west1 or us'
            ;;
        backblaze)
            ask_field location "Enter the bucket's S3 endpoint (e.g. s3.us-west-004.backblazeb2.com):" yes
            backblaze_region "$location"
            ;;
        r2)
            ask_field location "Enter Cloudflare account ID (32 hex characters):" yes
            location=${location,,}
            if [[ ! $location =~ ^[0-9a-f]{32}$ ]]; then
                fail "Invalid Cloudflare account ID: expected exactly 32 hexadecimal characters."
            fi
            ;;
    esac
    ask_field key_id "Enter access key ID:"
    ask_field secret "Enter secret access key:"
    {
        [[ -z $prefix ]] || printf '%s\0' "$prefix"
        printf '%s\0%s\0%s\0%s' "$bucket" "$location" "$key_id" "$secret"
    } | encrypt_credential "$name"
    unset key_id secret
    mv -- "$temp_dir/$name.cred" "$config_dir/$name.cred"
}

# An S3-compatible store of the user's own: the endpoint is part of the
# credential, so one provider name covers RustFS, MinIO and the rest.
provision_s3() {
    local name=${1:-s3} prefix=${2:-} endpoint bucket region key_id secret
    printf 'Provisioning %s credentials...\n' "$(provider_label s3)"
    provider_hint s3
    ask_field endpoint "Enter endpoint URL (https://host or https://host:port):" yes
    endpoint=${endpoint%/}
    if [[ ! $endpoint =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]]; then
        fail "Invalid endpoint '$endpoint': expected https://host or https://host:port with no path."
    fi
    ask_field bucket "Enter bucket name:" yes
    validate_bucket s3 "$bucket"
    ask_field region "Enter region (default us-east-1):" yes allow_empty
    region=${region:-us-east-1}
    validate_dns_label 'region' "$region" 'us-east-1'
    ask_field key_id "Enter access key ID:"
    ask_field secret "Enter secret access key:"
    {
        [[ -z $prefix ]] || printf '%s\0' "$prefix"
        printf '%s\0%s\0%s\0%s\0%s' "$endpoint" "$bucket" "$region" "$key_id" "$secret"
    } | encrypt_credential "$name"
    unset key_id secret
    mv -- "$temp_dir/$name.cred" "$config_dir/$name.cred"
}

# provision_provider PROVIDER [CREDENTIAL_NAME PREFIX]
provision_provider() {
    case $1 in
        backblaze|aws|gcs|r2) provision_object_store "$1" "${2:-$1}" "${3:-}" ;;
        s3) provision_s3 "${2:-s3}" "${3:-}" ;;
        *) fail "Unknown storage provider: $1" ;;
    esac
}

# Returns 0 when a profile's credential decrypts and has its provider's field
# count, one more for an added profile's provider field; the plaintext only
# ever crosses a pipe, never a file or argv.
credential_format_ok() {
    local name=$1 credential=$2 expected_separators separators
    profile_provider "$name" || return 1
    case $profile_provider in
        s3) expected_separators=4 ;;
        *) expected_separators=3 ;;
    esac
    is_provider "$name" || expected_separators=$((expected_separators + 1))
    separators=$(systemd-creds decrypt --user --name="$(credential_name_of "$name")" "$credential" - 2>/dev/null | tr -dc '\0' | wc -c) || return 1
    (( separators == expected_separators ))
}

# --configure-storage NAME: reuses a saved credential that reads, asks for the
# key only when there is none or --replace-key was given, then makes NAME the
# profile vaults without switches of their own sync with.
configure_storage() {
    local name=$1 replace=$2 cname credential
    cname=$(credential_name_of "$name")
    credential="$config_dir/$cname.cred"
    if [[ $replace == no && -e $credential ]] && credential_format_ok "$name" "$credential"; then
        printf 'Reusing the saved %s credential.\n' "$(profile_label "$name")"
    elif is_provider "$name"; then
        provision_provider "$name"
    elif [[ $replace == yes ]] && profile_provider "$name"; then
        provision_provider "$profile_provider" "$cname" "$profile_provider"
    else
        fail "No readable profile named $name. Add it with $0 --add-profile $name PROVIDER."
    fi
    select_storage_provider "$name"
    printf 'Vaults without switches of their own now sync with %s. Pepper unchanged.\n' "$(profile_label "$name")"
}

# --add-profile NAME PROVIDER: saves a further bucket of any provider, such as
# a second Backblaze bucket. The default is left as it is.
add_profile() {
    local name=$1 provider=$2 replace=$3
    if is_provider "$name" || ! valid_profile_name "$name"; then
        fail "Invalid profile name '$name': use 1 to 32 lowercase letters, digits and hyphens, starting with a letter, other than ${providers[*]}."
    fi
    is_provider "$provider" || fail "Unknown storage provider '$provider'. Expected one of: ${providers[*]}."
    if [[ -e "$config_dir/storage-$name.cred" && $replace == no ]]; then
        fail "A profile named $name exists. Pass --replace-key to enter its key again."
    fi
    provision_provider "$provider" "storage-$name" "$provider"
    printf 'Profile %s (%s) saved. Switch it on for a vault in the Storage panel.\n' \
        "$name" "$(provider_label "$provider")"
}

# --list-storage: the profiles, the default, and each vault's own switches.
list_storage() {
    local file name label
    read_storage_provider
    printf 'Profiles:\n'
    for file in "$config_dir"/*.cred; do
        [[ -e $file ]] || continue
        name=${file##*/}
        name=${name%.cred}
        if [[ $name == storage-* ]]; then
            name=${name#storage-}
            valid_profile_name "$name" && ! is_provider "$name" || continue
        else
            is_provider "$name" || continue
        fi
        if profile_provider "$name"; then
            label=$(provider_label "$profile_provider")
        else
            label='unreadable'
        fi
        if [[ $name == "$active_provider" ]]; then
            label="$label, the default"
        fi
        printf '  %s (%s)\n' "$name" "$label"
    done
    printf 'Vaults with switches of their own:\n'
    for file in "$config_dir"/*.storage; do
        [[ -e $file ]] || continue
        name=${file##*/}
        name=${name%.storage}
        if [[ -s $file ]]; then
            printf '  %s: %s\n' "$name" "$(tr '\n' ' ' < "$file" | sed 's/ $//')"
        else
            printf '  %s: every switch off\n' "$name"
        fi
    done
    printf 'Other vaults sync with %s.\n' "$(profile_label "$active_provider")"
}

# Atomically record the active provider. Call only after its credential is in place.
select_storage_provider() {
    local provider=$1
    printf '%s\n' "$provider" > "$temp_dir/$provider_file_name"
    chmod 600 -- "$temp_dir/$provider_file_name"
    mv -- "$temp_dir/$provider_file_name" "$config_dir/$provider_file_name"
}

# Sets active_provider from the provider file; absent means legacy Backblaze.
read_storage_provider() {
    local file="$config_dir/$provider_file_name"
    if [[ ! -e $file ]]; then
        active_provider=backblaze
        return
    fi
    active_provider=$(<"$file")
    if ! is_provider "$active_provider" && ! valid_profile_name "$active_provider"; then
        fail "Invalid storage provider in $file: '$active_provider'. Expected one of: ${providers[*]}, or an added profile. Run $0 --configure-storage NAME to repair it."
    fi
}

# Sets selected_provider interactively; empty input keeps the Backblaze default.
choose_provider() {
    local choice
    printf 'Choose the remote storage used to sync the vault:\n'
    printf '  1) Backblaze B2 (default)\n  2) Amazon S3\n  3) Google Cloud Storage\n  4) Cloudflare R2\n  5) Custom S3, any S3-compatible endpoint (RustFS, MinIO, ...)\n'
    read -r -p 'Provider [1-5 or name, default 1]: ' choice || choice=''
    case ${choice,,} in
        ''|1|backblaze|b2) selected_provider=backblaze ;;
        2|aws) selected_provider=aws ;;
        3|gcs|gcp|google) selected_provider=gcs ;;
        4|r2|cloudflare) selected_provider=r2 ;;
        5|s3|custom|rustfs|minio) selected_provider=s3 ;;
        *) fail "Unknown storage provider '$choice'. Expected one of: ${providers[*]}." ;;
    esac
}

# A security key is a hidraw device; systemd's udev rules tag it for the
# logged-in user. Without them Keptino cannot open the key, so say so now.
check_security_key_access() {
    local rules
    for rules in /usr/lib/udev/rules.d/60-fido-id.rules /lib/udev/rules.d/60-fido-id.rules /etc/udev/rules.d/60-fido-id.rules; do
        [[ -r "$rules" ]] && return 0
    done
    printf 'No FIDO udev rules found (60-fido-id.rules). Security keys will not be usable until the udev package provides them.\n' >&2
}

# The pepper is derived by the installed keptino binary, which locks its
# memory for the 4 GiB derivation; --restore-pepper runs before the build, so
# it needs a package that already has --derive-pepper.
require_installed_keptino() {
    local installed
    installed=$(dpkg-query -W -f='${Version}' keptino 2>/dev/null) || installed=''
    if [[ -z "$installed" || ! -x /usr/bin/keptino ]] || ! dpkg --compare-versions "$installed" ge 0.2.2; then
        fail "Restoring the pepper needs Keptino 0.2.2 or newer installed (found '${installed:-none}'). Run $0 without arguments first to build and install it."
    fi
}

provision_pepper() {
    printf 'Deriving pepper from your original seed (requires 4 GiB of memory)...\n'
    systemd-ask-password -n "Enter original pepper seed:" | \
        ../ci/heavy /usr/bin/keptino --derive-pepper | \
        systemd-creds encrypt --user --name=pepper - "$temp_dir/pepper.cred"
    local pepper
    pepper=$(systemd-creds decrypt --user --name=pepper "$temp_dir/pepper.cred" -)
    if [[ ! "$pepper" =~ ^[[:xdigit:]]{64}$ ]]; then
        unset pepper
        printf 'Generated pepper is invalid; existing credential was preserved.\n' >&2
        exit 1
    fi
    unset pepper
    chmod 600 -- "$temp_dir/pepper.cred"
    if [[ -e "$config_dir/pepper.cred" ]]; then
        local backup
        backup=$(mktemp "$config_dir/pepper.cred.backup.XXXXXXXX")
        cp -- "$config_dir/pepper.cred" "$backup"
        printf 'Previous encrypted pepper saved to %s\n' "$backup"
    fi
    mv -- "$temp_dir/pepper.cred" "$config_dir/pepper.cred"
}

# A DigiSafe installation becomes a Keptino one in three independent steps,
# each of which does nothing when its work is already done, so an interrupted
# run finishes on the next one: the directory moves (a single rename), vault
# files take the .keptino extension, and the pepper is re-wrapped from the old
# credential name to the new one through a pipe, never a file. Provider
# credentials need no change: their systemd-creds name is unchanged. Nothing
# here needs the seed; if the TPM refuses the old pepper, the old file is kept
# and the usual seed prompt or --restore-pepper takes over.
legacy_config_dir="$HOME/.config/digisafe"

migrate_legacy_config_dir() {
    [[ -d "$legacy_config_dir" ]] || return 0
    if [[ -e "$config_dir" ]]; then
        printf 'Leaving the old DigiSafe directory %s in place: %s already exists.\n' "$legacy_config_dir" "$config_dir"
        return
    fi
    printf 'Moving the DigiSafe configuration %s to %s...\n' "$legacy_config_dir" "$config_dir"
    mv -- "$legacy_config_dir" "$config_dir"
}

# Renames every <db>.digisafe to <db>.keptino. When both exist, both are kept
# and Keptino opens the .keptino one. Hidden files are never touched: the old
# application left .<db>.digisafe temporaries behind interrupted saves.
migrate_legacy_vaults() {
    local vault target
    for vault in "$config_dir"/*.digisafe; do
        [[ -e "$vault" ]] || continue
        target="${vault%.digisafe}.keptino"
        if [[ -e "$target" ]]; then
            printf 'Both %s and %s exist; Keptino uses the .keptino file and leaves the other untouched.\n' \
                "$(basename -- "$vault")" "$(basename -- "$target")"
            continue
        fi
        mv -- "$vault" "$target"
        printf 'Renamed vault %s to %s\n' "$(basename -- "$vault")" "$(basename -- "$target")"
    done
}

migrate_legacy_pepper() {
    local old="$config_dir/digipepper.cred"
    [[ -e "$old" && ! -e "$config_dir/pepper.cred" ]] || return 0
    printf 'Re-wrapping the pepper credential under its new name...\n'
    if systemd-creds decrypt --user --name=digipepper "$old" - 2>/dev/null \
        | systemd-creds encrypt --user --name=pepper - "$temp_dir/pepper.cred" 2>/dev/null \
        && [[ -s "$temp_dir/pepper.cred" ]]; then
        chmod 600 -- "$temp_dir/pepper.cred"
        mv -- "$temp_dir/pepper.cred" "$config_dir/pepper.cred"
        rm -f -- "$old"
        printf 'Pepper credential is now %s.\n' "$config_dir/pepper.cred"
    else
        rm -f -- "$temp_dir/pepper.cred"
        printf 'The TPM would not release the old pepper credential; %s is kept for recovery. Setup will ask for the original pepper seed instead.\n' "$old" >&2
    fi
}

prepare_config_dir() {
    config_dir="$HOME/.config/keptino"
    migrate_legacy_config_dir
    mkdir -p -- "$config_dir"
    chmod 700 -- "$config_dir"
    temp_dir=$(mktemp -d "$config_dir/.setup.XXXXXXXX")
    trap 'rm -rf -- "$temp_dir"' EXIT
    migrate_legacy_vaults
    migrate_legacy_pepper
}

require_credential_tools() {
    local tool
    for tool in "$@"; do
        command -v "$tool" >/dev/null
    done
}

# Exercise user-scoped encryption before requesting any real secrets.
check_credential_encryption() {
    printf 'keptino-setup-check' | systemd-creds encrypt --user --name=setup-check - "$temp_dir/check.cred"
    systemd-creds decrypt --user --name=setup-check "$temp_dir/check.cred" /dev/null
}

replace_key=no
case "${1:-}" in
    --reset-backblaze|--restore-pepper|--list-storage)
        [[ $# == 1 ]] || { usage >&2; exit 2; }
        ;;
    --configure-storage)
        [[ $# == 2 || ( $# == 3 && $3 == --replace-key ) ]] || { usage >&2; exit 2; }
        [[ $# == 2 ]] || replace_key=yes
        if ! is_provider "$2" && ! valid_profile_name "$2"; then
            printf "Unknown storage profile '%s'.\n" "$2" >&2
            usage >&2
            exit 2
        fi
        ;;
    --add-profile)
        [[ $# == 3 || ( $# == 4 && $4 == --replace-key ) ]] || { usage >&2; exit 2; }
        [[ $# == 3 ]] || replace_key=yes
        ;;
    -h|--help)
        usage
        exit 0
        ;;
    '') ;;
    *) usage >&2; exit 2 ;;
esac

if [[ -n "${1:-}" ]]; then
    prepare_config_dir
    case "$1" in
        --restore-pepper)
            require_installed_keptino
            require_credential_tools systemd-creds systemd-ask-password
            provision_pepper
            printf 'Pepper credential restored. Try opening your existing vault.\n'
            ;;
        --reset-backblaze)
            require_credential_tools systemd-creds systemd-ask-password
            provision_object_store backblaze
            read_storage_provider
            printf 'Backblaze B2 credentials updated. Pepper unchanged.\n'
            if [[ $active_provider != backblaze ]]; then
                printf 'Vaults without switches of their own still sync with %s. Run %s --configure-storage backblaze to change that.\n' \
                    "$(profile_label "$active_provider")" "$0"
            fi
            ;;
        --configure-storage)
            require_credential_tools systemd-creds systemd-ask-password
            check_credential_encryption
            configure_storage "$2" "$replace_key"
            ;;
        --add-profile)
            require_credential_tools systemd-creds systemd-ask-password
            check_credential_encryption
            add_profile "$2" "$3" "$replace_key"
            ;;
        --list-storage)
            require_credential_tools systemd-creds
            list_storage
            ;;
    esac
    exit 0
fi

printf "Checking Keptino dependencies...\n"
for tool in cargo rustc sudo apt-get dpkg-query; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf "Missing %s. Setup requires Debian/Ubuntu, sudo, and a working Rust toolchain.\n" "$tool" >&2
        exit 1
    fi
done
cargo --version
rustc --version

packages=(build-essential pkg-config dpkg-dev systemd libcap2-bin libwayland-dev libxkbcommon-dev)
missing=()
for package in "${packages[@]}"; do
    if [[ $(dpkg-query -W -f='${Status}' "$package" 2>/dev/null || true) != 'install ok installed' ]]; then
        missing+=("$package")
    fi
done
if (( ${#missing[@]} )); then
    sudo apt-get update
    sudo apt-get install -y "${missing[@]}"
fi
if ! cargo deb --version >/dev/null 2>&1; then
    # --force: cargo skips a crate it has on record even when the binary is broken.
    # The version is pinned because `cargo install` ignores the dependency
    # cooldown in .cargo/config.toml; bump it deliberately after review.
    ../ci/heavy cargo install cargo-deb --version 3.6.3 --locked --force
    cargo deb --version >/dev/null
fi
require_credential_tools systemd-creds systemd-ask-password
pkg-config --exists wayland-client xkbcommon
check_security_key_access

prepare_config_dir
check_credential_encryption


# Only the selected provider and the pepper are used by Keptino.
read_storage_provider
unreadable_credentials=0
for name in pepper "$active_provider"; do
    if [[ $name == pepper ]]; then
        cname=pepper
    else
        cname=$(credential_name_of "$name")
    fi
    credential="$config_dir/$cname.cred"
    [[ -e "$credential" ]] || continue
    chmod 600 -- "$credential"
    if [[ ! -s "$credential" ]]; then
        printf "Existing credential is empty: %s. Restore or repair it before rerunning.\n" "$credential" >&2
        exit 1
    fi
    if ! systemd-creds decrypt --user --name="$cname" "$credential" - >/dev/null; then
        printf 'Cannot decrypt %s.\n' "$credential" >&2
        case "$name" in
            pepper)
                printf 'If you have the original pepper seed, run %s --restore-pepper. Otherwise keep this file for recovery in its original boot state.\n' "$0" >&2 ;;
            backblaze)
                printf 'To re-enter the Backblaze B2 application key, run %s --reset-backblaze.\n' "$0" >&2 ;;
            *)
                printf 'To re-enter the %s credentials, run %s --configure-storage %s --replace-key.\n' "$(profile_label "$name")" "$0" "$name" >&2 ;;
        esac
        unreadable_credentials=1
        continue
    fi
    if [[ "$name" == pepper ]]; then
        pepper=$(systemd-creds decrypt --user --name=pepper "$credential" -)
        if [[ ! "$pepper" =~ ^[[:xdigit:]]{64}$ ]]; then
            unset pepper
            printf 'Saved pepper is invalid: expected 64 hex characters. Restore the original pepper or recreate it using the original seed before opening an existing vault.\n' >&2
            exit 1
        fi
        unset pepper
    elif ! credential_format_ok "$name" "$credential"; then
        if [[ $name == backblaze ]]; then
            printf 'Backblaze B2 credentials made before ADR 0085 are for the native API, which sent the key with every request.\n' >&2
        fi
        printf 'Saved %s credential has an unexpected format. Run %s --configure-storage %s --replace-key to re-enter it.\n' \
            "$(profile_label "$name")" "$0" "$name" >&2
        exit 1
    fi
done
if (( unreadable_credentials )); then
    fail 'Setup stopped before the build. Rerun setup after recovering the listed credentials.'
fi

# Dependency advisories are reported, never fatal: an offline host or a stale
# advisory database must not block an install. Install the tool with
# `cargo install cargo-audit --locked` to enable the check.
if cargo audit --version >/dev/null 2>&1; then
    printf 'Checking dependency advisories (accepted ones are listed with reasons in .cargo/audit.toml)...\n'
    if ! (cd .. && cargo audit); then
        printf 'cargo audit reported advisories above; review them. Setup continues.\n' >&2
    fi
else
    printf 'cargo-audit is not installed; skipping the dependency advisory check.\n'
fi

printf "Building and installing Keptino before requesting credentials...\n"
# The reproducible build (ADR 0031): the same bytes linux/repro-check.sh
# verifies, with its SHA256SUMS and BUILDINFO beside it in target/deb.
./build-deb.sh
sudo dpkg -i ../target/deb/keptino_*.deb

if [[ ! -e "$config_dir/pepper.cred" ]]; then
    provision_pepper
else
    printf "Reusing existing pepper credential.\n"
fi

if [[ -e "$config_dir/$(credential_name_of "$active_provider").cred" ]]; then
    printf "Reusing the saved %s credential.\n" "$(profile_label "$active_provider")"
elif [[ -e "$config_dir/$provider_file_name" ]]; then
    is_provider "$active_provider" \
        || fail "The default profile $active_provider has no credential. Add it with $0 --add-profile $active_provider PROVIDER."
    printf "Storage provider %s is selected but has no credentials yet.\n" "$(provider_label "$active_provider")"
    provision_provider "$active_provider"
else
    choose_provider
    provision_provider "$selected_provider"
    select_storage_provider "$selected_provider"
    active_provider=$selected_provider
fi

printf "Keptino setup finished. Vaults without switches of their own sync with %s.\n" "$(profile_label "$active_provider")"
