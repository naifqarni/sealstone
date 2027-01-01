//! English and Arabic strings. Every key must have both languages: a
//! missing one fails to compile.

use leptos::prelude::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Ar,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Ar => "ar",
        }
    }
    pub fn dir(self) -> &'static str {
        match self {
            Lang::En => "ltr",
            Lang::Ar => "rtl",
        }
    }
    pub fn from_code(s: &str) -> Option<Self> {
        match s {
            "en" => Some(Lang::En),
            "ar" => Some(Lang::Ar),
            _ => None,
        }
    }
}

macro_rules! strings {
    ($($k:ident => $en:literal, $ar:literal;)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum K { $($k),* }
        pub fn text(lang: Lang, k: K) -> &'static str {
            match (lang, k) {
                $((Lang::En, K::$k) => $en, (Lang::Ar, K::$k) => $ar,)*
            }
        }
    };
}

strings! {
    Tagline => "Your files, sealed on your device.", "ملفاتك مختومة على جهازك.";
    TaglineSub => "Everything is encrypted before it leaves this browser. Only you and the people you add can open it, not even the server that stores it.", "يُشفَّر كل شيء قبل أن يغادر هذا المتصفح. لا يفتحه إلا أنت ومن تضيفهم، ولا حتى الخادم الذي يخزّنه.";
    PointKeys => "Keys made and kept on your device", "مفاتيح تُنشأ وتبقى على جهازك";
    PointSigned => "Every change signed by the person who made it", "كل تغيير موقَّع ممن أجراه";
    PointWitness => "History checked by independent witnesses", "سجل يتحقق منه شهود مستقلون";
    SignIn => "Sign in", "تسجيل الدخول";
    SignInTitle => "Welcome back", "مرحبًا بعودتك";
    SignUp => "Create account", "إنشاء حساب";
    SignUpTitle => "Create your account", "أنشئ حسابك";
    Username => "Username", "اسم المستخدم";
    UsernameHint => "Lower-case letters, digits, dots and dashes. Others use it to share with you.", "أحرف إنجليزية صغيرة وأرقام ونقاط وشرطات. يستخدمه الآخرون للمشاركة معك.";
    Password => "Password", "كلمة المرور";
    PasswordHint => "At least 12 characters. A few unrelated words work well.", "١٢ حرفًا على الأقل. بضع كلمات غير مترابطة خيار جيد.";
    RepeatPassword => "Repeat password", "أعد كتابة كلمة المرور";
    PasswordsDiffer => "The passwords don't match.", "كلمتا المرور غير متطابقتين.";
    PasswordShort => "Use at least 12 characters.", "استخدم ١٢ حرفًا على الأقل.";
    NewHere => "New here?", "جديد هنا؟";
    HaveAccount => "Already have an account?", "لديك حساب بالفعل؟";
    Forgot => "Forgot your password?", "نسيت كلمة المرور؟";
    Unlocking => "Unlocking your keys…", "جارٍ فتح مفاتيحك…";
    Creating => "Creating your keys…", "جارٍ إنشاء مفاتيحك…";
    PasswordStays => "Your password is never sent to the server.", "لا تُرسل كلمة المرور إلى الخادم أبدًا.";
    Show => "Show", "إظهار";
    Hide => "Hide", "إخفاء";

    RecoveryTitle => "Save your recovery code", "احفظ رمز الاسترداد";
    RecoveryBody => "If you forget your password, this code is the only way back to your files. Nobody can reset it for you, including us.", "إذا نسيت كلمة المرور، فهذا الرمز هو الطريق الوحيد للعودة إلى ملفاتك. لا يستطيع أحد إعادة تعيينه لك، ولا نحن.";
    Copy => "Copy", "نسخ";
    Copied => "Copied", "تم النسخ";
    DownloadFile => "Download as a file", "تنزيل كملف";
    SavedCheck => "I've stored this code somewhere safe, away from this device.", "حفظت هذا الرمز في مكان آمن بعيدًا عن هذا الجهاز.";
    Continue => "Continue", "متابعة";
    RecoveryFileHead => "Sealstone recovery code", "رمز الاسترداد في Sealstone";
    RecoveryFileNote => "Keep this somewhere safe. With your username, it opens your account if you forget your password.", "احفظه في مكان آمن. مع اسم المستخدم، يفتح حسابك إذا نسيت كلمة المرور.";

    RecoverTitle => "Use your recovery code", "استخدم رمز الاسترداد";
    RecoverBody => "Enter your username and recovery code, then choose a new password. You'll get a new code and the old one stops working.", "أدخل اسم المستخدم ورمز الاسترداد، ثم اختر كلمة مرور جديدة. ستحصل على رمز جديد ويتوقف القديم عن العمل.";
    RecoveryCode => "Recovery code", "رمز الاسترداد";
    NewPassword => "New password", "كلمة المرور الجديدة";
    RecoverButton => "Open my account", "افتح حسابي";
    NewCodeTitle => "Here's your new recovery code", "هذا رمز الاسترداد الجديد";
    BackToSignIn => "Back to sign in", "العودة لتسجيل الدخول";

    MyFiles => "My files", "ملفاتي";
    SharedSpaces => "Shared spaces", "المساحات المشتركة";
    NewSpace => "New shared space", "مساحة مشتركة جديدة";
    NewSpaceBody => "A shared space has its own key. Everyone you add can open what's inside.", "للمساحة المشتركة مفتاحها الخاص. يستطيع كل من تضيفه فتح ما بداخلها.";
    NoSpaces => "Spaces you create or join show here.", "تظهر هنا المساحات التي تنشئها أو تنضم إليها.";
    Upload => "Upload", "رفع";
    NewFolder => "New folder", "مجلد جديد";
    Name => "Name", "الاسم";
    Create => "Create", "إنشاء";
    Cancel => "Cancel", "إلغاء";
    Save => "Save", "حفظ";
    Modified => "Modified", "آخر تعديل";
    Size => "Size", "الحجم";
    By => "by", "بواسطة";
    Folder => "Folder", "مجلد";
    EmptyTitle => "Nothing here yet", "لا شيء هنا بعد";
    EmptyBody => "Drop files anywhere on this page, or use Upload. They're encrypted before they leave this device.", "أفلت الملفات في أي مكان من الصفحة أو استخدم «رفع». تُشفَّر قبل أن تغادر هذا الجهاز.";
    DropHere => "Drop to encrypt and upload", "أفلت للتشفير والرفع";
    Encrypting => "Encrypting", "جارٍ التشفير";
    Uploaded => "Encrypted and uploaded", "تم التشفير والرفع";
    FilesCount => "{} files", "{} ملفات";
    Download => "Download", "تنزيل";
    // Transfers panel (ui/transfers.rs)
    Transfers => "Transfers", "عمليات النقل";
    TrUploadingOf => "Uploading {} of {}", "جارٍ رفع {} من {}";
    TrDownloadingOf => "Downloading {} of {}", "جارٍ تنزيل {} من {}";
    TrTransferringOf => "Transferring {} of {}", "جارٍ نقل {} من {}";
    TrAllDone => "All transfers finished", "اكتملت كل عمليات النقل";
    TrSomeFailed => "{} didn't finish", "لم يكتمل {}";
    TrWaiting => "Waiting", "في الانتظار";
    TrStarting => "Checking…", "جارٍ التحقق…";
    TrSizeOf => "{} of {}", "{} من {}";
    TrPerSec => "{}/s", "{}/ث";
    TrLeft => "{} left", "متبقٍ {}";
    TrSecs => "{} s", "{} ث";
    TrMins => "{} min", "{} د";
    TrHours => "{} h", "{} س";
    TrUploaded => "Encrypted and uploaded", "شُفّر ورُفع";
    TrDownloaded => "Checked and downloaded", "تم التحقق منه وتنزيله";
    TrCancelled => "Cancelled", "أُلغي";
    TrRetry => "Try again", "أعد المحاولة";
    TrRetryAll => "Try all again", "أعد محاولة الكل";
    TrCancelAll => "Cancel all", "إلغاء الكل";
    TrCancelAllAsk => "Stop every transfer that hasn't finished?", "إيقاف كل عمليات النقل غير المكتملة؟";
    TrKeepGoing => "Keep going", "متابعة";
    TrCollapse => "Hide transfers", "إخفاء عمليات النقل";
    TrExpand => "Show transfers", "إظهار عمليات النقل";
    TrClear => "Clear finished", "مسح المكتملة";
    TrBadFile => "This file didn't pass its checks, so it wasn't saved.", "لم يجتز هذا الملف التحقق، لذلك لم يُحفظ.";
    Rename => "Rename", "إعادة تسمية";
    Move => "Move", "نقل";
    Delete => "Delete", "حذف";
    More => "More", "المزيد";
    DeleteTitle => "Delete “{}”?", "حذف «{}»؟";
    DeleteBody => "It's removed for everyone in this space.", "سيُحذف لدى جميع أعضاء هذه المساحة.";
    DeleteFolderBody => "Everything inside it is removed too, for everyone in this space.", "سيُحذف كل ما بداخله أيضًا، لدى جميع أعضاء هذه المساحة.";
    MoveTitle => "Move “{}”", "نقل «{}»";
    MoveHere => "Move here", "انقل هنا";
    Share => "Share", "مشاركة";
    People => "People", "الأشخاص";
    Filter => "Filter", "تصفية";
    NoMatch => "No names here match.", "لا توجد أسماء مطابقة هنا.";
    NoPreview => "This kind of file can't be previewed here. Download it to open it.", "لا يمكن معاينة هذا النوع من الملفات هنا. نزّله لفتحه.";
    Close => "Close", "إغلاق";
    ViewOnly => "View only", "عرض فقط";
    Loading => "Loading…", "جارٍ التحميل…";
    // Shared screens (lists, previews, menus).
    LoadFailed => "This couldn't be loaded", "تعذّر تحميل هذا";
    EmptyViewOnly => "You can view this folder but not add to it.", "يمكنك عرض هذا المجلد دون الإضافة إليه.";
    NotFoundBody => "The link may be old, or the folder was moved or deleted.", "ربما الرابط قديم، أو نُقل المجلد أو حُذف.";
    Select => "Select", "تحديد";
    SelectAll => "Select all", "تحديد الكل";
    SelectItem => "Select {}", "تحديد {}";
    SelectedCount => "{} selected", "المحدد: {}";
    ClearSelection => "Clear selection", "إلغاء التحديد";
    MovedManyToTrash => "Moved {} items to the trash", "نُقل {} عناصر إلى المحذوفات";
    MoveManyTitle => "Move {} items", "نقل {} عناصر";
    Open => "Open", "فتح";
    NOfM => "{} of {}", "{} من {}";
    NoPreviewBody => "Files of this type stay closed in the browser, so nothing inside them can run in this page.", "تبقى ملفات هذا النوع مغلقة في المتصفح، فلا يعمل شيء بداخلها في هذه الصفحة.";
    ModifiedBy => "By", "بواسطة";
    DecryptedHere => "Decrypted in this browser only", "فُكّ تشفيره في هذا المتصفح فقط";
    BrokenSpace => "Failed its security check", "لم تجتز فحص الأمان";
    BrokenSpaceHint => "This space's history didn't check out, so its files stay closed. Open it to see why.", "لم يجتز سجل هذه المساحة الفحص، لذا تبقى ملفاتها مغلقة. افتحها لترى السبب.";
    Role => "Role", "الدور";
    UsernamePlaceholder => "username", "اسم المستخدم";
    OwnerHelp => "Owners can add and remove people and change roles, and edit everything.", "يستطيع المالكون إضافة الأشخاص وإزالتهم وتغيير الأدوار، وتعديل كل شيء.";
    EditorHelp => "Can add, rename, move and delete files and folders.", "يستطيع إضافة الملفات والمجلدات وإعادة تسميتها ونقلها وحذفها.";
    ViewerHelp => "Can open and download files, but not change them.", "يستطيع فتح الملفات وتنزيلها دون تغييرها.";
    RestoreAll => "Restore all", "استعادة الكل";
    RestoredMany => "Restored {} items", "استُعيد {} عناصر";
    RestoreSomeTaken => "{} items stayed in the trash because something with the same name is already there.", "بقي {} عناصر في المحذوفات لأن عنصرًا بالاسم نفسه موجود بالفعل.";
    TryAgain => "Try again", "حاول مجددًا";
    Opening => "Opening Sealstone…", "جارٍ فتح Sealstone…";
    Offline => "You're offline. Changes will fail until the connection is back.", "أنت غير متصل. ستفشل التغييرات حتى يعود الاتصال.";
    UploadFolderShort => "Folder", "مجلد";
    TrashEmptyBody => "When you or anyone in this space deletes something, it waits here until it is restored or deleted for good.", "عندما تحذف أنت أو أي عضو في هذه المساحة شيئًا، ينتظر هنا حتى يُستعاد أو يُحذف نهائيًا.";
    Preview => "Preview", "معاينة";
    Details => "Details", "التفاصيل";
    Type => "Type", "النوع";
    Previous => "Previous", "السابق";
    Next => "Next", "التالي";
    Decrypting => "Decrypting…", "جارٍ فك التشفير…";
    Back => "Back", "رجوع";
    Menu => "Menu", "القائمة";

    Verified => "Verified", "تم التحقق";
    VerifiedDetail => "This device checked every change in this space. {} of {} independent witnesses confirm everyone sees the same history.", "تحقق هذا الجهاز من كل تغيير في هذه المساحة. {} من {} شهود مستقلين يؤكدون أن الجميع يرى السجل نفسه.";
    VerifiedMore => "Each change is signed by the person who made it. If the server altered, hid or reordered anything, this would turn red.", "كل تغيير موقَّع ممن أجراه. لو غيّر الخادم شيئًا أو أخفاه أو أعاد ترتيبه لتحوّل هذا إلى الأحمر.";
    Tampered => "Can't verify", "تعذّر التحقق";
    TamperedDetail => "This device found changes it can't verify, so it stopped showing this space. Your files are safe; tell your administrator.", "وجد هذا الجهاز تغييرات لا يمكنه التحقق منها، فتوقف عن عرض هذه المساحة. ملفاتك آمنة؛ أبلغ المسؤول.";
    Checked => "Checked {}", "آخر تحقق {}";
    PendingChanges => "{} recent changes are waiting for the witnesses to confirm them.", "{} تغييرات حديثة بانتظار تأكيد الشهود.";
    RefusedTitle => "Some changes were refused", "رُفضت بعض التغييرات";
    RefusedBody => "This device refused changes in this space's history that it couldn't verify. They're not shown, and nothing else is affected.", "رفض هذا الجهاز تغييرات في سجل هذه المساحة لم يتمكن من التحقق منها. لا تُعرض، ولا يتأثر شيء آخر.";
    RefusedItem => "Change #{} by {}", "التغيير رقم {} من {}";

    PeopleIn => "Share “{}”", "مشاركة «{}»";
    SharedWithMe => "Shared with me", "تمت مشاركته معي";
    SharedWithMeEmpty => "Files and folders people share with you show here.", "تظهر هنا الملفات والمجلدات التي يشاركها الآخرون معك.";
    ShareFirstNote => "Only you can open “{}” now. When you add someone, it gets keys of its own and stays where it is in your files.", "لا يستطيع فتح «{}» الآن غيرك. عند إضافة شخص، يحصل على مفاتيح خاصة به ويبقى في مكانه بين ملفاتك.";
    SharedBy => "Shared by {}", "شاركه {}";
    SharedWithCount => "Shared with {} people", "تمت مشاركته مع {} أشخاص";
    SharedWithOne => "Shared with 1 person", "تمت مشاركته مع شخص واحد";
    SharedOnlyYou => "Shared, only you have it now", "مشترك، ولا يملكه الآن غيرك";
    ErrHoldsShared => "Something inside this folder is already shared. For now, share the items separately.", "يحتوي هذا المجلد على عنصر تمت مشاركته من قبل. شارك العناصر كلًا على حدة في الوقت الحالي.";
    ErrAlreadyShared => "This is already shared.", "تمت مشاركة هذا من قبل.";
    AddPerson => "Add someone by username", "أضف شخصًا باسم المستخدم";
    Add => "Add", "إضافة";
    Owner => "Owner", "مالك";
    Editor => "Can edit", "يمكنه التعديل";
    Viewer => "Can view", "يمكنه العرض";
    You => "You", "أنت";
    Remove => "Remove", "إزالة";
    RemoveTitle => "Remove {}?", "إزالة {}؟";
    RemoveBody => "Their access ends now and it gets a new key. They can't open anything added or changed from now on. Copies they already downloaded stay with them.", "ينتهي وصوله الآن ويحصل على مفتاح جديد. لن يستطيع فتح أي شيء يُضاف أو يُعدَّل من الآن. النسخ التي نزّلها سابقًا تبقى لديه.";
    AddNote => "People you add can open everything in it, including earlier versions.", "يستطيع من تضيفهم فتح كل ما فيه، بما في ذلك الإصدارات السابقة.";
    IdentityProven => "Identity proven in the public log", "الهوية مثبتة في السجل العام";
    SafetyNumber => "Safety number", "رقم الأمان";
    CompareHint => "To be certain, ask {} to read the number on their Settings page. It should match.", "للتأكد، اطلب من {} قراءة الرقم في صفحة الإعدادات لديه. يجب أن يتطابق.";
    PersonalNoShare => "“My files” is only ever yours. To work with others, share a file or folder in it.", "«ملفاتي» لك وحدك دائمًا. للعمل مع آخرين، شارك ملفًا أو مجلدًا منها.";
    OnlyOwners => "Only owners can change who's here.", "يستطيع المالكون فقط تغيير الأعضاء.";
    LastOwner => "There must always be an owner.", "يجب أن يكون هناك مالك دائمًا.";
    Members => "{} people", "{} أشخاص";
    OnePerson => "Only you", "أنت فقط";

    Settings => "Settings", "الإعدادات";
    Account => "Account", "الحساب";
    YourSafety => "Your safety number", "رقم الأمان الخاص بك";
    YourSafetyHelp => "People you work with can compare this with what they see, to be sure they reached you and not an impostor.", "يستطيع من تعمل معهم مقارنته بما يرونه، للتأكد من أنهم وصلوا إليك لا إلى منتحل.";
    Sessions => "Signed-in browsers", "المتصفحات المسجَّل دخولها";
    SessionsHelp => "Sign out anywhere you don't recognise, then change your password.", "سجّل الخروج من أي مكان لا تعرفه، ثم غيّر كلمة المرور.";
    ThisBrowser => "This browser", "هذا المتصفح";
    SignOutThere => "Sign out", "تسجيل الخروج";
    LastActive => "Last active {}", "آخر نشاط {}";
    ChangePassword => "Change password", "تغيير كلمة المرور";
    ChangePasswordHelp => "Your keys stay the same; only the lock on them changes.", "تبقى مفاتيحك كما هي؛ يتغير القفل عليها فقط.";
    CurrentPassword => "Current password", "كلمة المرور الحالية";
    PasswordChanged => "Password changed.", "تم تغيير كلمة المرور.";
    Recovery => "Recovery code", "رمز الاسترداد";
    RecoveryHelp => "If someone may have seen your recovery code, replace it. You need the current code and your password; the old code stops working at once. A lost code can't be replaced here, so keep the new one somewhere safe.", "إذا ربما رأى أحد رمز الاسترداد، استبدله. تحتاج إلى الرمز الحالي وكلمة المرور؛ ويتوقف الرمز القديم فورًا. لا يمكن استبدال رمز مفقود هنا، فاحفظ الرمز الجديد في مكان آمن.";
    HeldBannerOne => "{} used their recovery code and is suspended until you check them", "استخدم {} رمز الاسترداد وهو موقوف حتى تتحقق منه";
    KeyChangesBannerOne => "{}'s security keys changed. Check them", "تغيّرت مفاتيح أمان {}. تحقق منها";
    TheirNumber => "Their safety number now", "رقم الأمان الخاص بهم الآن";
    HeldBanner => "{} people used their recovery code and are suspended until you check them", "استخدم {} أشخاص رمز الاسترداد وهم موقوفون حتى تتحقق منهم";
    NewDeviceBanner => "A new device was added to your account. Check it", "أُضيف جهاز جديد إلى حسابك. تحقق منه";
    NewTag => "New", "جديد";
    SingleWitnessNote => "This server is checked by only one witness. If that witness worked with the server, they could hide changes from you.", "يتحقق من هذا الخادم شاهد واحد فقط. إذا تعاون هذا الشاهد مع الخادم، فيمكنهما إخفاء تغييرات عنك.";
    LostSpaceBannerOne => "A space you could open is no longer listed: {}. If nobody removed you, the server may be withholding it. Dismiss", "لم تعد مساحة كنت تفتحها ظاهرة: {}. إذا لم يُزِلك أحد، فقد يكون الخادم يحجبها. تجاهل";
    LostSpaceBannerUnnamed => "A space you could open on this browser is no longer listed. If nobody removed you, the server may be withholding it. Dismiss", "لم تعد مساحة كنت تفتحها على هذا المتصفح ظاهرة. إذا لم يُزِلك أحد، فقد يكون الخادم يحجبها. تجاهل";
    LostSpacesBanner => "{} spaces you could open are no longer listed. If nobody removed you, the server may be withholding them. Dismiss", "لم تعد {} مساحات كنت تفتحها ظاهرة. إذا لم يُزِلك أحد، فقد يكون الخادم يحجبها. تجاهل";
    NewDeviceNote => "Added from another of your devices just now. If it isn't yours, remove it.", "أُضيف للتو من جهاز آخر لك. إذا لم يكن لك، أزله.";
    HeldTitle => "Suspended until you check them", "موقوفون حتى تتحقق منهم";
    HeldHelp => "These people used their recovery code, so they have new keys. They're suspended from the space and can't see new files until you compare the safety number with them, in person or on a call, and let them back in.", "استخدم هؤلاء رمز الاسترداد، فلديهم مفاتيح جديدة. أوقفوا من المساحة ولن يروا الملفات الجديدة حتى تقارن رقم الأمان معهم، شخصيًا أو في مكالمة، وتعيدهم.";
    HeldWho => "{} in {}", "{} في {}";
    LetBackIn => "The numbers match, let them back in", "الأرقام متطابقة، أعدهم";
    LetBackInDone => "{} can read {} again.", "يستطيع {} قراءة {} مجددًا.";
    MakeNewCode => "Make a new code", "إنشاء رمز جديد";
    ConfirmWithPassword => "Enter your password to continue.", "أدخل كلمة المرور للمتابعة.";
    Appearance => "Appearance", "المظهر";
    Light => "Light", "فاتح";
    Dark => "Dark", "داكن";
    MatchDevice => "Match device", "حسب الجهاز";
    Language => "Language", "اللغة";
    SignOut => "Sign out", "تسجيل الخروج";
    Done => "Done", "تم";

    ErrBadCredentials => "That username and password don't match.", "اسم المستخدم وكلمة المرور غير متطابقين.";
    ErrUsernameTaken => "Someone already uses this username.", "يستخدم شخص آخر اسم المستخدم هذا.";
    ErrBadUsername => "Use 3 to 32 lower-case letters, digits, dots, dashes or underscores, starting with a letter.", "استخدم من ٣ إلى ٣٢ حرفًا إنجليزيًا صغيرًا أو أرقامًا أو نقاطًا أو شرطات، تبدأ بحرف.";
    ErrUnknownPerson => "Nobody uses this username.", "لا أحد يستخدم اسم المستخدم هذا.";
    ErrKeyNotProven => "This person's identity couldn't be proven in the public log, so nothing was shared.", "تعذّر إثبات هوية هذا الشخص في السجل العام، لذلك لم تتم المشاركة.";
    ErrBadCode => "That recovery code doesn't match this account.", "رمز الاسترداد لا يطابق هذا الحساب.";
    ErrNameTaken => "Something with this name is already here.", "يوجد عنصر بهذا الاسم هنا بالفعل.";
    ErrNotAllowed => "You don't have permission to do that.", "ليس لديك إذن بذلك.";
    ErrIntegrity => "This space's history doesn't check out. Nothing was changed.", "سجل هذه المساحة غير سليم. لم يتغير شيء.";
    ErrOffline => "Can't reach the server. Check your connection and try again.", "تعذّر الوصول إلى الخادم. تحقق من الاتصال وحاول مجددًا.";
    ErrOther => "Something went wrong. Try again.", "حدث خطأ ما. حاول مجددًا.";
    ErrKeyChanged => "This person's security keys changed since you last worked with them. Before sharing anything, compare safety numbers with them.", "تغيّرت مفاتيح الأمان لهذا الشخص منذ آخر تعامل معه. قبل مشاركة أي شيء، قارن أرقام الأمان معه.";
    ErrSignedOut => "Your session has ended. Sign in again.", "انتهت جلستك. سجّل الدخول مجددًا.";
    ErrAlreadyMember => "They're already in this space.", "هذا الشخص موجود في المساحة بالفعل.";
    ErrPersonalNoShare => "“My files” can't be shared as a whole. Share a file or folder in it instead.", "لا يمكن مشاركة «ملفاتي» كلها. شارك ملفًا أو مجلدًا منها بدلًا من ذلك.";
    ErrNoAccess => "You no longer have access to this space.", "لم يعد لديك وصول إلى هذه المساحة.";
    ErrOnlyOwners => "Only owners can do that.", "يستطيع المالكون فقط فعل ذلك.";
    ErrViewOnly => "You can only view this.", "يمكنك العرض فقط.";
    ErrRemoveSelf => "You can't remove yourself. Ask another owner.", "لا يمكنك إزالة نفسك. اطلب ذلك من مالك آخر.";
    ErrBusy => "Others are changing this space right now. Try again.", "يغيّر آخرون هذه المساحة الآن. حاول مجددًا.";
    ErrPasswordLong => "That password is too long.", "كلمة المرور طويلة جدًا.";
    ErrPasswordWeak => "That password is too easy to guess. Add a few uncommon words.", "كلمة المرور سهلة التخمين. أضف بضع كلمات غير مألوفة.";
    ErrNoKeys => "This device doesn't have this space's keys.", "لا يملك هذا الجهاز مفاتيح هذه المساحة.";
    ErrRateLimited => "Too many tries. Wait a few minutes and try again.", "محاولات كثيرة. انتظر بضع دقائق ثم حاول مجددًا.";
    ErrQuota => "There's no storage left for this account.", "لم تعد هناك مساحة تخزين متبقية لهذا الحساب.";
    Strength0 => "Very easy to guess", "سهلة التخمين جدًا";
    Strength1 => "Easy to guess", "سهلة التخمين";
    Strength2 => "Could be guessed", "يمكن تخمينها";
    Strength3 => "Almost there: add another word", "اقتربت: أضف كلمة أخرى";
    Strength4 => "Strong", "قوية";
    ErrMessage => "The server refused this request.", "رفض الخادم هذا الطلب.";
    InviteCode => "Invite code", "رمز الدعوة";
    InviteHint => "This server only lets people with an invite create accounts.", "يسمح هذا الخادم بإنشاء الحسابات لمن لديهم دعوة فقط.";
    ErrInviteNeeded => "Enter a valid invite code from your administrator.", "أدخل رمز دعوة صالحًا من المسؤول.";
    ErrSignupClosed => "This server isn't taking new accounts. Ask its administrator.", "لا يقبل هذا الخادم حسابات جديدة. تواصل مع المسؤول عنه.";
    ErrUnavailable => "The server is waiting for its witnesses. Try again in a minute.", "الخادم بانتظار الشهود. حاول مرة أخرى بعد دقيقة.";
    ErrTooLarge => "That's too large for this server.", "هذا أكبر مما يقبله هذا الخادم.";
    ErrTooManyDevices => "This account has the most devices it can have. Remove one first.", "وصل هذا الحساب إلى أقصى عدد من الأجهزة. أزل جهازًا أولًا.";
    ErrCrossSite => "This page and the server don't match. Open the site again from its own address.", "هذه الصفحة لا تطابق الخادم. افتح الموقع مرة أخرى من عنوانه.";
    ErrTrustConflict => "The server's history contradicts what this browser saw before.", "يتعارض سجل الخادم مع ما رآه هذا المتصفح سابقًا.";
    ConfirmTitle => "Check you kept it", "تأكد من أنك حفظته";
    ConfirmBody => "Type group {} of your recovery code (groups are counted from the left), from the copy you stored. This shows that copy works.", "اكتب المجموعة رقم {} من رمز الاسترداد (تُعدّ المجموعات من اليسار)، من النسخة التي حفظتها. هذا يثبت أن النسخة صالحة.";
    GroupLabel => "Group", "المجموعة";
    GroupWrong => "That doesn't match. Check the code you stored.", "غير مطابق. تحقق من الرمز الذي حفظته.";
    ApproveThisTitle => "Approve this browser", "اعتمد هذا المتصفح";
    ApproveThisBody => "Your password is right. This browser doesn't hold your keys yet, so a device you already use has to hand them over.", "كلمة المرور صحيحة. هذا المتصفح لا يحمل مفاتيحك بعد، لذا يجب أن يسلّمها جهاز تستخدمه بالفعل.";
    ApproveStep1 => "On a device where you're signed in, open Settings.", "على جهاز سجّلت الدخول فيه، افتح الإعدادات.";
    ApproveStep2 => "Under Devices, choose Approve a new device.", "ضمن الأجهزة، اختر «اعتماد جهاز جديد».";
    ApproveStep3 => "Scan this code, or type the letters below.", "امسح هذا الرمز، أو اكتب الأحرف أدناه.";
    WaitingUntil => "Waiting for approval. The code expires {}.", "بانتظار الاعتماد. تنتهي صلاحية الرمز {}.";
    AskAgain => "Ask again", "اطلب مجددًا";
    NoOtherDevice => "No other device? Use your recovery code", "لا يوجد جهاز آخر؟ استخدم رمز الاسترداد";
    ApproveTitle => "Approve a new device", "اعتماد جهاز جديد";
    ApproveWarning => "Only enter a code shown on a device you're holding right now. Anyone you approve can open all your files.", "لا تُدخل إلا رمزًا ظاهرًا على جهاز تمسكه الآن. من تعتمده يستطيع فتح كل ملفاتك.";
    NoRequests => "No device is asking right now. Sign in on the new device first; its request shows here.", "لا يوجد جهاز يطلب الآن. سجّل الدخول على الجهاز الجديد أولًا؛ سيظهر طلبه هنا.";
    AskedAt => "Asked {}", "طلب {}";
    TheirCode => "Code shown on the new device", "الرمز الظاهر على الجهاز الجديد";
    TheirCodeHint => "26 letters and digits. Dashes and spaces don't matter.", "٢٦ حرفًا ورقمًا. لا تهم الشرطات والمسافات.";
    ApproveButton => "Approve", "اعتماد";
    Approved => "Device approved", "تم اعتماد الجهاز";
    ApprovedName => "{} is approved", "تم اعتماد {}";
    ApprovedBody => "It is opening your files now. You can remove it any time under Devices.", "إنه يفتح ملفاتك الآن. يمكنك إزالته في أي وقت من قسم الأجهزة.";
    AlarmTitle => "Sealstone stopped to protect you", "توقف Sealstone لحمايتك";
    AlarmBody => "The server is showing this browser an older or different history than it saw before. That can mean the server was tampered with.", "يعرض الخادم على هذا المتصفح سجلًا أقدم أو مختلفًا عمّا رآه سابقًا. قد يعني ذلك أن الخادم تعرّض للعبث.";
    UploadFiles => "Upload files", "رفع ملفات";
    UploadFolder => "Upload a folder", "رفع مجلد";
    TooManyFiles => "That's more than {} files at once. Upload fewer at a time.", "هذا أكثر من {} ملف دفعة واحدة. ارفع عددًا أقل في كل مرة.";
    Trash => "Trash", "المحذوفات";
    TrashNote => "Deleted items stay here, for everyone in the space, until someone deletes them for good.", "تبقى العناصر المحذوفة هنا لجميع أعضاء المساحة، حتى يحذفها أحدهم نهائيًا.";
    TrashEmpty => "Nothing in the trash", "لا شيء في المحذوفات";
    Restore => "Restore", "استعادة";
    Restored => "Restored “{}”", "تمت استعادة «{}»";
    RestoreNameTaken => "Can't restore “{}”: something with that name is already there. Rename it first.", "تعذّرت استعادة «{}»: يوجد عنصر بالاسم نفسه. غيّر اسمه أولًا.";
    DeleteForever => "Delete for good", "حذف نهائي";
    EmptyTrash => "Empty trash", "إفراغ المحذوفات";
    PurgeTitle => "Delete “{}” for good?", "حذف «{}» نهائيًا؟";
    PurgeBody => "It can't be brought back, by you or anyone in this space.", "لا يمكن استعادته بعد ذلك، لا منك ولا من أي عضو في هذه المساحة.";
    EmptyTrashTitle => "Empty the trash?", "إفراغ المحذوفات؟";
    EmptyTrashBody => "{} items are deleted for good, for everyone in this space.", "ستُحذف {} عناصر نهائيًا لدى جميع أعضاء هذه المساحة.";
    MovedToTrash => "Moved “{}” to the trash", "نُقل «{}» إلى المحذوفات";
    Undo => "Undo", "تراجع";
    AlarmIdentity => "The server is showing different security keys for your own account than the ones your devices made. The server may be pretending to be you.", "يعرض الخادم مفاتيح أمان لحسابك تختلف عن المفاتيح التي أنشأتها أجهزتك. قد يكون الخادم ينتحل هويتك.";
    AlarmWhat => "Nothing was changed. Don't sign in again from this browser; tell your administrator, and include the time this happened.", "لم يتغير شيء. لا تسجّل الدخول مجددًا من هذا المتصفح؛ أبلغ المسؤول واذكر وقت حدوث ذلك.";
    Devices => "Devices", "الأجهزة";
    DevicesHelp => "Browsers that hold your keys. Remove any you don't recognise. A device stolen while it was unlocked keeps the keys it already has.", "المتصفحات التي تحمل مفاتيحك. أزل أي جهاز لا تعرفه. الجهاز المسروق وهو مفتوح يحتفظ بالمفاتيح التي لديه.";
    ApproveNew => "Approve a new device", "اعتماد جهاز جديد";
    Added => "Added {}", "أُضيف {}";
    RemoveDeviceTitle => "Remove {}?", "إزالة {}؟";
    RemoveDeviceBody => "Your account gets new keys without it, and every space moves to them, so it can't open anything new. People you share with will see that your keys changed. If it was stolen while unlocked, it keeps what it already opened.", "سيحصل حسابك على مفاتيح جديدة بدونه، وتنتقل إليها كل المساحات، فلا يستطيع فتح أي شيء جديد. سيرى من تشاركهم أن مفاتيحك تغيّرت. إذا سُرق وهو مفتوح، يحتفظ بما فتحه سابقًا.";
    DeviceRemoved => "{} was removed. Your account has new keys.", "أُزيل {}. لحسابك مفاتيح جديدة الآن.";
    ErrWrongPassword => "That password isn't right.", "كلمة المرور غير صحيحة.";
    NewKeys => "Account keys", "مفاتيح الحساب";
    NewKeysHelp => "If you think your keys were exposed, make new ones. Every space moves to the new keys and the old ones stop working.", "إذا ظننت أن مفاتيحك انكشفت، أنشئ مفاتيح جديدة. تنتقل كل المساحات إلى المفاتيح الجديدة وتتوقف القديمة عن العمل.";
    MakeNewKeys => "Make new keys", "إنشاء مفاتيح جديدة";
    NewKeysBody => "People you share with will see that your keys changed, and your safety number will be new. Your devices and recovery code keep working.", "سيرى من تشاركهم أن مفاتيحك تغيّرت، وسيكون رقم الأمان جديدًا. تبقى أجهزتك ورمز الاسترداد صالحة.";
    NewKeysDone => "Your account has new keys.", "لحسابك مفاتيح جديدة الآن.";
    KeyChangesTitle => "Security keys changed", "تغيّرت مفاتيح أمان";
    KeyChangesHelp => "These people now have new keys. That's normal after a new device or a lost one, but check the new number with them in person or on a call before you share anything sensitive.", "لدى هؤلاء مفاتيح جديدة الآن. هذا طبيعي بعد جهاز جديد أو مفقود، لكن تحقق من الرقم الجديد معهم شخصيًا أو في مكالمة قبل مشاركة أي شيء حساس.";
    KeyChangeByRecovery => "Changed with their recovery code.", "تغيّرت برمز الاسترداد الخاص بهم.";
    OldNumber => "Before", "قبل";
    NewNumber => "Now", "الآن";
    MarkChecked => "I've checked these", "تحققت منها";
    KeyChangesBanner => "Security keys changed for {} of your contacts. Check them", "تغيّرت مفاتيح أمان {} من جهات اتصالك. تحقق منها";
    KeepDevices => "Keep my other devices signed in", "إبقاء أجهزتي الأخرى مسجّلة الدخول";
    KeepDevicesHint => "Leave this off if a device was lost or stolen.", "اتركه مغلقًا إذا فُقد جهاز أو سُرق.";
    AccountChangedTitle => "Sign in again", "سجّل الدخول مجددًا";
    AccountChangedBody => "Your account's keys or devices changed on another device, so this browser was signed out. If you didn't do this, use your recovery code.", "تغيّرت مفاتيح حسابك أو أجهزته من جهاز آخر، فسُجّل خروج هذا المتصفح. إذا لم تفعل ذلك، استخدم رمز الاسترداد.";
    AccountRecoveredTitle => "Your account was recovered", "تم استرداد حسابك";
    AccountRecoveredBody => "Someone used your recovery code. If that wasn't you, use your recovery code now: it takes the account back and signs the other person out.", "استخدم أحدهم رمز الاسترداد الخاص بك. إذا لم تكن أنت، استخدم رمز الاسترداد الآن: يستعيد الحساب ويُخرج الشخص الآخر.";
    UseRecoveryCode => "Use my recovery code", "استخدام رمز الاسترداد";
    SignInAgain => "Sign in again", "تسجيل الدخول مجددًا";
    ErrAccountChanged => "Your account changed on another device. Sign in again.", "تغيّر حسابك من جهاز آخر. سجّل الدخول مجددًا.";
    SignOutForget => "Sign out and forget this browser", "تسجيل الخروج ونسيان هذا المتصفح";
    ErrDeviceCode => "That code doesn't match this request. Don't approve it.", "الرمز لا يطابق هذا الطلب. لا تعتمده.";
    ErrDeviceExpired => "This request has expired. Ask again on the new device.", "انتهت صلاحية هذا الطلب. اطلب مجددًا على الجهاز الجديد.";
    NotFoundTitle => "This page doesn't exist", "هذه الصفحة غير موجودة";
    GoHome => "Go to my files", "اذهب إلى ملفاتي";
    // Settings and sign-in polish.
    CapsLockOn => "Caps Lock is on", "مفتاح الأحرف الكبيرة مفعّل";
    CopyFailed => "Couldn't copy", "تعذّر النسخ";
    SettingsNav => "Settings sections", "أقسام الإعدادات";
    SecurityGroup => "Security", "الأمان";
    RecoveryGroup => "Recovery", "الاسترداد";
    SafetyShow => "Show safety number", "إظهار رقم الأمان";
    SafetyHide => "Hide safety number", "إخفاء رقم الأمان";
    SafetyHowTo => "Compare it in person or on a call you trust: they see the same 60 digits next to your name in a shared space's people list. It isn't secret, but don't trust a number sent by the same route you're checking.", "قارنه وجهًا لوجه أو في مكالمة تثق بها: يرون الأرقام الستين نفسها بجانب اسمك في قائمة أعضاء المساحة المشتركة. الرقم ليس سرًّا، لكن لا تثق برقم وصلك عبر الطريق نفسه الذي تتحقق منه.";
    CopyNumber => "Copy number", "نسخ الرقم";
    SignOutOthers => "Sign out everywhere else", "تسجيل الخروج من كل مكان آخر";
    SignOutOthersBody => "Every other browser goes back to the sign-in page. Approved devices keep their keys, so also remove any lost device under Devices.", "يعود كل متصفح آخر إلى صفحة تسجيل الدخول. تحتفظ الأجهزة المعتمدة بمفاتيحها، فأزل أيضًا أي جهاز مفقود من قسم الأجهزة.";
    SignedOutOthers => "Signed out everywhere else.", "تم تسجيل الخروج من كل مكان آخر.";
    SignedOutThere => "Signed out of that browser.", "تم تسجيل الخروج من ذلك المتصفح.";
    OnlyThisBrowser => "Only this browser is signed in.", "هذا المتصفح وحده مسجَّل الدخول.";
    SignedInAt => "Signed in {}", "سجّل الدخول {}";
    PrintCode => "Print", "طباعة";
    RecoveryStep => "Step {} of 2", "الخطوة {} من ٢";
    RecoveryStatus => "Your recovery code was shown once, when it was made. It can't be shown again: Sealstone keeps no copy that anyone could read.", "عُرض رمز الاسترداد مرة واحدة عند إنشائه. لا يمكن عرضه مجددًا: لا يحتفظ Sealstone بأي نسخة يمكن لأحد قراءتها.";
    ReplaceCode => "Replace recovery code", "استبدال رمز الاسترداد";
    RemoveDeviceAria => "Remove {}", "إزالة {}";
    SignOutAria => "Sign out of {}", "تسجيل الخروج من {}";
    SigninHistory => "Sign-in history", "سجل تسجيل الدخول";
    SigninHistoryHelp => "Where and when your account was used in the last {} days, including tries that didn't get in. Each entry is locked with your account key as it's written, so only your devices can read this list.", "أين ومتى استُخدم حسابك خلال آخر {} يومًا، ومنها المحاولات التي لم تنجح. يُقفَل كل سجل بمفتاح حسابك لحظة كتابته، فلا يقرأ هذه القائمة إلا أجهزتك.";
    HistSignUp => "Account created", "أُنشئ الحساب";
    HistSignIn => "Signed in", "تسجيل دخول";
    HistNewBrowser => "Right password from a new browser", "كلمة مرور صحيحة من متصفح جديد";
    HistNotFinished => "Sign-in not finished (wrong password or cancelled)", "تسجيل دخول لم يكتمل (كلمة مرور خاطئة أو أُلغي)";
    HistFailed => "Sign-in failed", "فشل تسجيل الدخول";
    HistReauthFailed => "Wrong password typed while signed in", "كُتبت كلمة مرور خاطئة أثناء تسجيل الدخول";
    HistManyFailed => "{} more tries that didn't get in", "{} محاولة أخرى لم تنجح";
    HistRecoveryCode => "Recovery code used", "استُخدم رمز الاسترداد";
    HistRecovered => "Account recovered with the recovery code", "استُرد الحساب برمز الاسترداد";
    HistPasswordChanged => "Password changed", "تغيّرت كلمة المرور";
    HistDeviceRequested => "A browser asked to be approved", "طلب متصفح الموافقة عليه";
    HistDeviceApproved => "New device approved", "تمت الموافقة على جهاز جديد";
    HistKeysRotated => "New account keys made", "أُنشئت مفاتيح حساب جديدة";
    HistSessionEnded => "A browser was signed out", "سُجّل خروج متصفح";
    HistUnreadable => "Older entry", "سجل أقدم";
    HistUnreadableBody => "Locked with account keys this browser no longer has.", "مقفل بمفاتيح حساب لم تعد لدى هذا المتصفح.";
    HistEmpty => "Nothing yet.", "لا شيء بعد.";
    HistOlder => "Show older", "عرض الأقدم";
    HistNote => "Places are rough guesses from the address, looked up on our server; a VPN changes them. See something you don't recognise? Sign it out, then change your password.", "الأماكن تقدير تقريبي من العنوان يُحسب على خادمنا، وتغيّرها الشبكات الافتراضية (VPN). هل ترى شيئًا لا تعرفه؟ سجّل خروجه، ثم غيّر كلمة المرور.";
    CopyCode => "Copy code", "نسخ الرمز";
    CopiedBriefly => "Copied, cleared in a minute", "تم النسخ، ويُمسح بعد دقيقة";
    ApproveConfirmTitle => "Approve {}?", "اعتماد {}؟";
    ApproveConfirmBody => "Only approve a browser you are holding right now. Whoever you approve can open all your files. If someone sent you this link or code, don't approve it.", "لا تعتمد إلا متصفحًا بين يديك الآن. من تعتمده يستطيع فتح كل ملفاتك. إذا أرسل لك أحد هذا الرابط أو الرمز، فلا تعتمده.";
    ApprovingWho => "Request from {}, asked {}", "طلب من {}، أُرسل {}";
    FromLinkNote => "You opened an approval link. Check that the request below is the browser in front of you.", "فتحت رابط اعتماد. تأكد أن الطلب أدناه هو المتصفح الذي أمامك.";
    Theme => "Theme", "المظهر العام";
}

#[derive(Clone, Copy)]
pub struct I18n {
    pub lang: RwSignal<Lang>,
}

impl I18n {
    pub fn t(&self, k: K) -> &'static str {
        text(self.lang.get(), k)
    }
    /// Replaces each `{}` in order.
    pub fn f(&self, k: K, args: &[&str]) -> String {
        fill(self.t(k), args)
    }
}

pub fn fill(template: &str, args: &[&str]) -> String {
    let mut out = String::new();
    let mut parts = template.split("{}");
    if let Some(first) = parts.next() {
        out.push_str(first);
    }
    for (i, p) in parts.enumerate() {
        out.push_str(args.get(i).copied().unwrap_or(""));
        out.push_str(p);
    }
    out
}

pub fn use_i18n() -> I18n {
    expect_context::<I18n>()
}

/// Shorthand for a reactive string in views.
pub fn tr(k: K) -> impl Fn() -> &'static str + Copy + Send + Sync + 'static {
    let i = use_i18n();
    move || i.t(k)
}

pub fn err_key(e: &crate::client::ClientError) -> K {
    use crate::client::ClientError::*;
    match e {
        BadCredentials => K::ErrBadCredentials,
        UsernameTaken => K::ErrUsernameTaken,
        BadUsername => K::ErrBadUsername,
        UnknownPerson => K::ErrUnknownPerson,
        KeyNotProven => K::ErrKeyNotProven,
        BadCode => K::ErrBadCode,
        NameTaken => K::ErrNameTaken,
        NotAllowed => K::ErrNotAllowed,
        IntegrityFailure => K::ErrIntegrity,
        Offline => K::ErrOffline,
        KeyChanged(_) => K::ErrKeyChanged,
        SignedOut => K::ErrSignedOut,
        InviteNeeded => K::ErrInviteNeeded,
        TrustConflict => K::ErrTrustConflict,
        Impersonation => K::AlarmIdentity,
        AccountChanged(_) => K::ErrAccountChanged,
        Refused { code, .. } => code_key(code),
        Cancelled => K::TrCancelled,
        Other(_) => K::ErrOther,
    }
}

/// Stable codes from the core and server.
fn code_key(code: &str) -> K {
    match code {
        "already_member" => K::ErrAlreadyMember,
        "personal_not_shareable" => K::ErrPersonalNoShare,
        "holds_shared" => K::ErrHoldsShared,
        "already_shared" | "not_personal" => K::ErrAlreadyShared,
        "access_ended" | "not_member" => K::ErrNoAccess,
        "owner_only" => K::ErrOnlyOwners,
        "view_only" => K::ErrViewOnly,
        "no_self_removal" => K::ErrRemoveSelf,
        "recovery_code_wrong" => K::ErrBadCode,
        "password_too_short" => K::PasswordShort,
        "password_too_long" => K::ErrPasswordLong,
        "password_weak" => K::ErrPasswordWeak,
        "no_keys" => K::ErrNoKeys,
        "not_head" | "busy" => K::ErrBusy,
        "rate_limited" => K::ErrRateLimited,
        "quota_exceeded" => K::ErrQuota,
        "username_taken" => K::ErrUsernameTaken,
        "device_code_mismatch" => K::ErrDeviceCode,
        "device_request_expired" => K::ErrDeviceExpired,
        "signup_closed" => K::ErrSignupClosed,
        "unavailable" => K::ErrUnavailable,
        "too_large" => K::ErrTooLarge,
        "too_many_devices" => K::ErrTooManyDevices,
        "cross_site" => K::ErrCrossSite,
        _ => K::ErrMessage,
    }
}

/// Western digits in English, Arabic-Indic in Arabic.
pub fn digits(lang: Lang, s: &str) -> String {
    match lang {
        Lang::En => s.to_string(),
        Lang::Ar => s
            .chars()
            .map(|c| match c {
                '0'..='9' => char::from_u32('٠' as u32 + (c as u32 - '0' as u32)).unwrap(),
                c => c,
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fill_replaces_in_order() {
        assert_eq!(fill("{} of {}", &["2", "3"]), "2 of 3");
        assert_eq!(fill("none", &["x"]), "none");
    }
    #[test]
    fn arabic_digits() {
        assert_eq!(digits(Lang::Ar, "a1 09"), "a١ ٠٩");
    }
}

/// "3 minutes ago" for recent times, a short date for older ones.
pub fn when(lang: Lang, secs: u64) -> String {
    if secs == 0 {
        return "—".into();
    }
    let now = js_sys::Date::now() / 1000.0;
    let diff = secs as f64 - now;
    let locales = js_sys::Array::of1(&lang.code().into());
    let ago = diff.abs();
    if ago < 7.0 * 86400.0 {
        let opts = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&opts, &"numeric".into(), &"auto".into());
        if lang == Lang::Ar {
            // Same digits as the rest of the Arabic screens.
            let _ = js_sys::Reflect::set(&opts, &"numberingSystem".into(), &"arab".into());
        }
        let rtf = js_sys::Intl::RelativeTimeFormat::new(&locales, &opts);
        let (v, unit) = if ago < 45.0 {
            (0.0, "second")
        } else if ago < 3600.0 {
            ((diff / 60.0).round(), "minute")
        } else if ago < 86400.0 {
            ((diff / 3600.0).round(), "hour")
        } else {
            ((diff / 86400.0).round(), "day")
        };
        return rtf.format(v, unit).into();
    }
    let opts = js_sys::Object::new();
    let _ = js_sys::Reflect::set(&opts, &"dateStyle".into(), &"medium".into());
    if lang == Lang::Ar {
        // Same digits as the rest of the Arabic screens.
        let _ = js_sys::Reflect::set(&opts, &"numberingSystem".into(), &"arab".into());
    }
    let dtf = js_sys::Intl::DateTimeFormat::new(&locales, &opts);
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(secs as f64 * 1000.0));
    dtf.format().call1(&dtf, &d).ok().and_then(|v| v.as_string()).unwrap_or_default()
}

/// A day the server keeps only to the UTC day (device added, last active):
/// "today", "yesterday", "3 days ago", then the date. Never an hour.
pub fn on_day(lang: Lang, secs: u64) -> String {
    if secs == 0 {
        return "—".into();
    }
    let today = (js_sys::Date::now() / 1000.0 / 86400.0).floor();
    let day = (secs as f64 / 86400.0).floor();
    let locales = js_sys::Array::of1(&lang.code().into());
    let opts = js_sys::Object::new();
    if lang == Lang::Ar {
        // Same digits as the rest of the Arabic screens.
        let _ = js_sys::Reflect::set(&opts, &"numberingSystem".into(), &"arab".into());
    }
    if (today - day).abs() < 7.0 {
        let _ = js_sys::Reflect::set(&opts, &"numeric".into(), &"auto".into());
        let rtf = js_sys::Intl::RelativeTimeFormat::new(&locales, &opts);
        return rtf.format(day - today, "day").into();
    }
    let _ = js_sys::Reflect::set(&opts, &"dateStyle".into(), &"medium".into());
    let _ = js_sys::Reflect::set(&opts, &"timeZone".into(), &"UTC".into());
    let dtf = js_sys::Intl::DateTimeFormat::new(&locales, &opts);
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(day * 86400.0 * 1000.0));
    dtf.format().call1(&dtf, &d).ok().and_then(|v| v.as_string()).unwrap_or_default()
}

/// The error as a person should read it.
pub fn err_text(i: I18n, e: &crate::client::ClientError) -> String {
    if let crate::client::ClientError::Refused { code, message } = e {
        let k = code_key(code);
        if k == K::ErrMessage {
            // Unknown code: our own generic words, plus the code for support.
            // The server's own text is never shown (SEAL-27).
            let _ = message;
            let safe: String = code.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(40).collect();
            return format!("{} ({safe})", i.t(k));
        }
        return i.t(k).to_string();
    }
    if let crate::client::ClientError::KeyChanged(u) = e {
        return format!("{} ({u})", i.t(K::ErrKeyChanged));
    }
    i.t(err_key(e)).to_string()
}
