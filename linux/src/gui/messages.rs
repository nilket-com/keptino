use crate::gui::keypad::{Layer, Target};
use crate::storage::keys::KeysOutcome;
use crate::storage::persistence::{
	Keep, MergeSource, OpenMerge, OpenedVault, Refusal, SaveStage, SaveToken,
};
use iced::widget::text_editor;
use libkeptino::vault::{EntryKind, HistoryState, Stamp};
use std::sync::{Arc, atomic::AtomicBool};
use zeroize::Zeroizing;

/// Which rows the list pane shows besides the find (ADR 0022).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum ListFilter {
	#[default]
	All,
	Tag(String),
	Weak,
}

/// A field of the entry that Inspect can fill from the derived view
/// (ADR 0070).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InspectField {
	Fingerprint,
	Path,
	Descriptor,
}

#[derive(Clone)]
pub enum HistoryMessage {
	OpenPanel,
	OpenEntry,
	Back,
	Choose(HistoryState),
	ChangeSetting,
	ClearAll,
	ClearLog,
	ClearEntry,
	Select(Stamp),
	Reveal(Stamp),
	Restore(Stamp),
}

#[derive(Clone)]
pub enum Message {
	AttemptUnlock,
	AttemptCreate,
	/// Opens the copy at this place in the unlock screen's choices
	/// (ADR 0088).
	OpenCopy(usize),
	CloseWindow,
	CopyUsername,
	CopyPassword,
	CopyPin,
	CopyNote,
	/// A revealed field copied or cut its own selection, through the timed
	/// clipboard (ADR 0078).
	SelectionCopied,
	DbNameChanged(String),
	DbPasswordChanged(Zeroizing<String>),
	DbPasswordConfirmChanged(Zeroizing<String>),
	DbPinChanged(Zeroizing<String>),
	DragWindow,
	FocusNext,
	FocusPrevious,
	/// Draws a new preview in the open generator panel.
	GeneratePassword,
	ToggleGenerator,
	TogglePreviewVisibility,
	/// Puts the preview into the password field as an unset edit.
	UseGenerated,
	GeneratorClassToggled(u8),
	GeneratorCountInput(String),
	GeneratorCountStep(i8),
	GeneratorKindToggled,
	HideHealth,
	HideKeys,
	Lock,
	NavigateNext,
	NavigatePrevious,
	/// A row of the list pane was pressed.
	OpenEntry(String),
	/// A chip under find was pressed.
	FilterChosen(ListFilter),
	FocusFind,
	/// Opens or closes the results under find.
	ToggleList,
	/// Moves the results' cursor up (-1) or down (1).
	ListCursor(i8),
	/// Closes whichever popover is open.
	Escape,
	None,
	PasswordEntryDelete,
	PasswordEntryRename,
	PasswordEntryRenameInput(String),
	PasswordEntryRenameConfirm,
	PasswordEntryRenameCancel,
	PasswordEntryNew,
	PasswordEntryRevert,
	PasswordEntryNameInput(String),
	PasswordEntryNoteAction(text_editor::Action),
	PasswordEntryPasswordInput(Zeroizing<String>),
	PasswordEntryPinInput(Zeroizing<String>),
	PasswordEntrySet,
	PasswordEntryTagsInput(String),
	PasswordEntryUrlInput(String),
	PasswordEntryUsernameInput(String),
	/// The randomized keypad (ADR 0053): opening it on a field from the icon
	/// beside it, a key by its position in the shuffled layout, and its
	/// controls.
	KeypadOpen(Target),
	KeypadPress(u8),
	KeypadLayer(Layer),
	KeypadBackspace,
	KeypadClear,
	KeypadShuffle,
	KeypadCancel,
	KeypadDone,
	/// The kind of the entry on screen (ADR 0055, ADR 0076): any kind for a
	/// new entry, a login or a Bitcoin backup for a stored one of the two.
	EntryKindChosen(EntryKind),
	/// A checklist's items (ADR 0076), each by its position: ticking one,
	/// removing one, the Add field's text and its Enter, and removing the
	/// checked ones.
	ChecklistToggle(usize),
	ChecklistRemove(usize),
	ChecklistAddInput(Zeroizing<String>),
	ChecklistAdd,
	/// Several lines were pasted into the Add field; each is an item.
	ChecklistPaste(Zeroizing<String>),
	ChecklistClearChecked,
	BitcoinDescriptorInput(Zeroizing<String>),
	BitcoinFingerprintInput(String),
	BitcoinPathInput(String),
	ToggleDescriptorVisibility,
	/// The word picker under the recovery phrase: its letters, a word
	/// clicked, Enter, and taking the last word off.
	WordPickerInput(Zeroizing<String>),
	WordPicked(&'static str),
	WordPickerSubmit,
	RemoveLastWord,
	/// Generate under the recovery phrase (ADR 0070): opening its strip, and
	/// making a phrase of that many words.
	TogglePhraseGenerator,
	GeneratePhrase(usize),
	/// Inspect (ADR 0070): the derived public view in place of the editor,
	/// its details, filling an empty field from it, and copying a receive
	/// address by its index.
	ShowInspect,
	HideInspect,
	InspectToggleDetails,
	InspectFill(InspectField),
	CopyAddress(usize),
	QueryInput(String),
	QuerySubmit,
	Save,
	ShowHealth,
	History(HistoryMessage),
	SaveResult(String),
	SaveStage(
		SaveToken,
		std::sync::Arc<std::sync::Mutex<Option<SaveStage>>>,
	),
	SiblingTab(Option<usize>),
	SiblingReveal,
	KeepVersion,
	SplitVersion,
	SplitName(String),
	ConfirmSplit,
	CancelSplit,
	ShowKeys,
	KeysPasswordInput(Zeroizing<String>),
	KeysConfirmInput(Zeroizing<String>),
	/// The new master password and its repetition, and the change itself
	/// (ADR 0061).
	KeysNewPasswordInput(Zeroizing<String>),
	KeysNewConfirmInput(Zeroizing<String>),
	ChangePassword,
	/// Protection strength (ADR 0042): a preset by index, the two fields,
	/// the speed measured here, and the change itself.
	StrengthPreset(usize),
	StrengthMemory(String),
	StrengthPasses(String),
	StrengthRate(Option<f64>),
	ChangeStrength,
	KeysPinInput(Zeroizing<String>),
	KeysToggleTouchOnly,
	ProtectVault,
	AddKey,
	RemoveKey(usize),
	ConfirmRemoveKey,
	CancelRemoveKey,
	KeysResult(Result<KeysOutcome, String>),
	Tick,
	ToggleCreate,
	TogglePasswordVisibility,
	TogglePinVisibility,
	ToggleNoteVisibility,
	UnlockResult(Result<OpenedVault, Refusal>),
	/// The Storage panel (ADR 0088).
	ShowStorage,
	HideStorage,
	/// Switches a profile's bucket on or off for the open vault.
	StorageSwitch(String, bool),
	StorageSwitched(Result<String, String>),
	/// Replace was pressed on a conflicting bucket; asks to confirm.
	StorageReplace(String),
	StorageReplaceConfirmed,
	StorageReplaceCanceled,
	/// Locks and offers that bucket's copy at unlock.
	StorageOpenCopy(String),
	StorageMergeDisplaced,
	StorageMergeAcross(MergeSource),
	MergePassword(Zeroizing<String>),
	MergePin(Zeroizing<String>),
	MergeOpen,
	MergeOpened(Arc<AtomicBool>, Result<Arc<OpenMerge>, String>),
	MergeKeep(Keep),
	MergeConfirm,
	MergeCancel,
	/// Uploads this device's copy to a bucket that lost its synced copy
	/// (ADR 0091).
	StorageRecover(String),
	/// The name typed for keeping the displaced copy as a new vault (ADR
	/// 0092).
	StorageKeepName(String),
	/// Keeps the displaced copy as a new vault under the name typed.
	StorageKeep,
	/// Discard was pressed on the displaced copy; asks to confirm.
	StorageDiscard,
	StorageDiscardConfirmed,
	StorageDiscardCanceled,
}
