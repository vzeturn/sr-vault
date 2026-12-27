@db . ./database.sh
@api . ./api.sh
@cert . ./certificate.sh
@ssh . ./ssh_key.sh
@fields . ./secret.sh

@db show() { local text; query "$SQL" >out || return; text=$(<out); printf '==\n%s\n' "${text//[[:space:]]/}"; }
@api show() { local text; call_api >out || return; text=$(<out); printf '==\n%s\n' "$text"; }
@cert show() { local text; call_with_certificate >out || return; text=$(<out); printf '==\n%s\n' "$text"; }
@ssh show() { ssh-add -q -D; load_key "$@"; echo ==; ssh-add -L | cut -d' ' -f2; }
@fields show() { local k; read_fields "$@"; echo ==; for k in "${!fields[@]}"; do printf '%s\t%s\n' "$k" "${fields[$k]}"; done; }
@ssh eval "$(ssh-agent)" >/dev/null
@ssh trap 'ssh-agent -k >/dev/null' EXIT

show
@rot show
@rot sh -c "$ROTATE"
@rot show
@rot,value show fresh
@rot,signs sh -c "$BREAK"
@rot,signs show || printf '==\nrefused\n'
