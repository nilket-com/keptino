# Keptino Design — Nautilus

Nautilus is the shared visual language for both Keptino heads: Linux
(ADR 0019) and Android (ADR 0020). Every screen draws its colors, type,
spacing and radii from this document.

## 1. Color tokens

| Role | Hex | Usage |
|---|---|---|
| Ground, primary | `#010101` | Main window and screen background |
| Ground, bar | `#040404` | Title bars, top bars, bottom bars |
| Ground, field | `#040408` | Text fields and password inputs |
| Ground, raised | `#0B0D14` | Cards, list surfaces, dialogs, bottom sheets |
| Border, cobalt | `#1E4D94` | Default field, card and button borders |
| Accent, cyan | `#20B4CC` | Actions, active focus borders, filled primary button when used |
| Brand / find, green | `#50B450` | Keptino brand mark, find input border, clean/saved state |
| Status, sky | `#74B8F4` | Status line text and neutral readouts |
| Caution, amber | `#D8B36A` | Unsaved/unset edits, weak passwords, cautions |
| Danger, rose | `#F08A8A` | Delete actions, errors, failures |
| Text, primary | `#E6E6E6` | Labels, entry names, field values |
| Text, muted | `#8A8F98` | Hints, secondary metadata, inactive controls |

## 2. Typography

- **Screen titles**: Inter 22 semibold.
- **Field values and buttons**: Inter 15.
- **Field labels**: Inter 12.
- **Monospace**: JetBrains Mono (or the platform monospace fallback) for
  secrets, numbers, entropy bits, local dates and times, and the status
  line.

## 3. Shape and spacing

- **Spacing rhythm**: 4 px (4 dp on Android) step — `8` inside groups,
  `16` between groups.
- **Corner radii**:
  - `8` — text fields and buttons
  - `14` — pills, chips and filter toggles
  - `16` — sheets and dialogs
- **Touch targets (Android)**: at least 44 dp (48 dp where layout permits).

## 4. Interaction rules

- **At most one filled cyan button per screen**: reserved for the committing
  action of ceremony and mobile screens (Unlock, Create, Keys, Android
  vault list `Save`, Android `Set entry`, Android generator `Use this
  password`). The Linux editor stays calm with no filled or colored action
  buttons: every button in its action row uses the uniform cobalt outline
  with primary light text, and the amber note carries the unsaved state.
- **Set and Save stay separate on both heads**: edits to a working entry
  apply to the open vault only when explicitly set (`Set entry`), and write
  to disk and sync only on `Save`. Accidental keystrokes on one entry are
  never silently saved alongside an intentional edit on another.
- **History setting changes and clears save at once**: unlike entry edits
  and `Restore` (which stage changes until `Save`), confirming a history
  setting change or any clear (`Clear all history`, `Clear change log`,
  entry `Clear history`) saves the vault immediately and refuses over
  unsaved edits or a running save. Every change of the history setting
  clears all entry history, logins and notes included (including when
  switching Bitcoin wallet history on or off); both heads warn of this
  before confirmation whenever the current setting is not `Off`.
- **Status line**: separate segments with `|` (no `>` or `<` wrappers).
- **Sealed secrets**: list views, top bars and the change log never read
  or render secret fields (password, PIN, note, recovery phrase, BIP39
  passphrase, descriptor). Secrets appear only when explicitly revealed or
  copied on the entry editor, or revealed inside a read-only sibling or
  entry history view (where they never copy).

## 5. Head layouts

### Linux (ADR 0019, ADR 0022, ADR 0105)

- **Title bar**: vault name beside icon buttons with tooltips for
  vault-level actions (`Password health`, `Password and keys`, `Storage`,
  `Change log and entry history`, `Lock`).
- **Find bar and results popover**: green-bordered find input across the
  top with match position and previous/next controls when closed. Typing,
  pressing the toggle, or `Ctrl+F` opens a floating results popover under
  find (no layout shift) with `All`, tag and `weak` chips plus scrollable
  rows showing initial tile, name, non-secret username, and `set`/`weak`
  flags from the core list projection.
- **Password generator popover**: die icon on the password field opens a
  floating generator popover under that field with masked preview, reveal
  and redraw, strength bar with whole bits, `Characters | Words`, length
  stepper, class pills, `Close`, and `Use this password`. Only one popover
  is open at a time.
- **Bottom row**: entry actions on the left (`New`, `Delete`, `Rename`,
  and `History` — enabled when the stored entry of a known kind has
  earlier contents or a history the core refuses to read, disabled
  otherwise, and omitted while a sibling tab is selected — plus
  kind-specific `Inspect` or `Clear checked`), and on the right the amber
  edit/unsaved indicator, `Revert`, `Set entry`, and `Save`. Every button
  uses the same cobalt outline with light text; the amber indicator
  carries the state.
- **History panel**: opened from the title bar's history icon in place of
  the editor, with `Back` at the bottom and the status line below. Two
  sections sit in one view:
  - **Entry history**: outline choice buttons (`Off`, `On`, `On, including
    Bitcoin wallets`, active choice outlined in cyan, stored setting
    labeled `(current)`), the 3-earlier-contents / 16 KiB note, `Change`
    (enabled when the choice differs), and `Clear all history` while the
    setting is not `Off`.
  - **Change log**: `Clear change log`, the note `"Entries are named as
    they are now."`, and newest-first scrollable event rows showing
    monospace sky local date and time, muted writer attribution, and
    primary-text action.
  - Setting changes and clears confirm on a second press with an inline
    amber prompt placed in that section; any change to the vault dismisses
    the prompt. Unreadable settings or change logs show an amber refusal
    line.
- **Entry history view**: opened from `History` in the entry action row
  for a stored entry of a known kind whose history holds earlier contents
  or cannot be read. Shows `History of '<name>'`, horizontal outline tabs
  newest first (`date · who`, active tab in cyan), read-only fields with
  secrets masked behind `Reveal secrets` / `Hide secrets` (never copied),
  and bottom actions (`Back`, `Reveal secrets` / `Hide secrets`, `Clear
  history`, `Restore`). `Clear history` confirms on a second press with an
  inline amber prompt. An unreadable entry history offers only `Clear
  history` and `Back`; an unreadable vault setting points to History and
  offers only `Back`. `Restore` stages the selected content back into the
  entry as unsaved; `Delete` warns when the entry has earlier contents or
  an unreadable history.

### Android (ADR 0020, ADR 0106)

- **Unlock**: vault name, master password, security-key hint when slots are
  present, filled cyan `Unlock`, `Create a new vault` text button, local-only
  switch, and a settings gear for setup/import/export.
- **Vault list**: top bar with vault name, amber `N set, not saved`
  indicator under it when changes are pending, filled cyan `Save`, lock
  icon, and overflow menu (`Health`, `Change master password`, `Keys`,
  `Protection strength`, `Export`, `Storage`, `History`, `Settings`);
  green-bordered find field; tag filter chips including `N weak`; entry
  rows with initial tile, name, non-secret username, and unsaved/weak
  flag; outlined `+` button for new entries; footer bar with monospace
  sync label, entry count and status line.
- **Entry**: top bar with back arrow, entry name, `Rename`, `History`
  (shown only for a stored entry of a known kind with earlier contents or
  a history the core refuses to read), and delete icon (whose confirmation
  dialog warns when history or siblings will also be deleted); grouped
  field cards with inline copy, reveal and generate icons; bottom bar with
  amber unset-edits note, `Revert`, and filled cyan `Set entry`. Leaving
  an entry with unset edits discards them rather than silently applying
  them.
- **History screen**: opened from `History` in the vault list's overflow
  menu in place of the list, with a top bar (`Back` arrow and `History ·
  <vault>`), scrollable body, and monospace status bar at the bottom. Two
  sections sit above and below a divider:
  - **Entry history**: three radio choices (`Off`, `On`, `On, including
    Bitcoin wallets`, stored setting labeled `(current)`), the
    3-earlier-contents / 16 KiB note, `Change` (enabled when the choice
    differs), and `Clear all history` while the setting is not `Off`.
  - **Change log**: the note `"Entries are named as they are now."`,
    `Clear change log`, and newest-first rows showing monospace sky
    `date · who` above primary-text action, marked `isSensitiveData`.
  - Setting changes and clears confirm in dialogs (`Change entry
    history?`, `Clear all history?`, `Clear the change log?`) bound to the
    shown setting or vault revision; dialogs close on save, merge, clear,
    reload, activity stop, or lock. Unreadable settings or change logs
    show their refusal line.
- **Entry history screen**: opened from `History` in the entry top bar
  (masking revealed entry and sibling fields first), showing `History of
  '<name>'`, `Clear history` (with its confirmation dialog bound to a
  native history token), and newest-first outlined cards labeled `date ·
  who` (marked `isSensitiveData`). Expanding a card shows non-secret
  fields and each secret field behind `Reveal <label>` / `Hide <label>` in
  the non-selectable, non-copyable view shared with siblings (wiped on
  hide, card switch, back, reload, or activity stop), plus `Restore` to
  stage the content back into the entry as unsaved. An unreadable entry
  history offers only `Clear history` and `Back`; an unreadable vault
  setting points to History and offers only `Back`.
- **Generator bottom sheet**: live preview (masked or revealed per user
  choice), strength bar with whole bits, `Characters | Words` segmented
  control, length slider, character-class pills, and filled cyan `Use this
  password`.
