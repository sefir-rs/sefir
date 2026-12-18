import * as React from "react";

export type Locale = "en" | "tr";

export const LOCALES: Locale[] = ["en", "tr"];

const STORAGE_KEY = "sefir.admin.locale";

const TR: Record<string, string> = {
  "Admin Console": "Yönetim Konsolu",
  "Sefir Admin Console": "Sefir Yönetim Konsolu",
  "Workspace": "Çalışma Alanı",
  "Secure API Demo": "Güvenli API Demosu",
  "Local development": "Yerel geliştirme",
  "Manage": "Yönetim",
  "Resources": "Kaynaklar",
  "Overview": "Genel Bakış",
  "Users": "Kullanıcılar",
  "Sessions": "Oturumlar",
  "Refresh tokens": "Yenileme belirteçleri",
  "API keys": "API anahtarları",
  "Audit log": "Denetim kaydı",
  "Admin navigation": "Yönetim gezinmesi",
  "Close navigation": "Gezinmeyi kapat",
  "Open navigation": "Gezinmeyi aç",
  "Close navigation overlay": "Gezinme katmanını kapat",
  "Sign out": "Çıkış yap",
  "Signed in": "Oturum açık",
  "API docs": "API belgeleri",
  "OpenAPI schema": "OpenAPI şeması",
  "Admin": "Yönetici",
  "Local demo": "Yerel demo",
  "Switch to light theme": "Açık temaya geç",
  "Switch to dark theme": "Koyu temaya geç",
  "Switch language": "Dili değiştir",
  "English": "İngilizce",
  "Turkish": "Türkçe",
  "Dismiss notification": "Bildirimi kapat",
  "Confirm": "Onayla",
  "Cancel": "İptal",
  "Refresh": "Yenile",
  "All": "Tümü",
  "Active": "Etkin",
  "Expired": "Süresi dolmuş",
  "Inactive": "Etkin değil",
  "Revoked": "İptal edilmiş",
  "Success": "Başarılı",
  "Failure": "Başarısız",
  "Denied": "Reddedildi",
  "Welcome back": "Tekrar hoş geldiniz",
  "Sign in to continue": "Devam etmek için oturum açın",
  "Use an administrator account for this workspace.": "Bu çalışma alanı için bir yönetici hesabı kullanın.",
  "Use demo": "Demoyu kullan",
  "Username": "Kullanıcı adı",
  "Password": "Parola",
  "Enter your password": "Parolanızı girin",
  "Sign in": "Oturum aç",
  "Signing in…": "Oturum açılıyor…",
  "Demo workspace": "Demo çalışma alanı",
  "Two-factor verification": "İki adımlı doğrulama",
  "Confirm it's you": "Bu sizin olduğunuzu doğrulayın",
  "Confirm it&apos;s you": "Bu sizin olduğunuzu doğrulayın",
  "Authentication code": "Kimlik doğrulama kodu",
  "Verifying…": "Doğrulanıyor…",
  "Verify and sign in": "Doğrula ve oturum aç",
  "Verify": "Doğrula",
  "Use another account": "Başka bir hesap kullan",
  "Local development template · Session cookie and CSRF protected": "Yerel geliştirme şablonu · Oturum çerezi ve CSRF korumalı",
  "Secure API workspace": "Güvenli API çalışma alanı",
  "Operate your API with calm confidence.": "API'nizi güvenle yönetin.",
  "A focused control room for authentication, sessions, keys, and the audit trail — wired straight into Sefir's secure defaults.": "Kimlik doğrulama, oturumlar, anahtarlar ve denetim kaydı için odaklanmış bir kontrol merkezi — doğrudan Sefir'in güvenli varsayılanlarına bağlı.",
  "Session control": "Oturum kontrolü",
  "Inspect active sessions and revoke access in one step.": "Etkin oturumları inceleyin ve erişimi tek adımda iptal edin.",
  "Scoped API keys": "Kapsamlı API anahtarları",
  "Issue, review, and revoke keys without exposing secrets.": "Sırları açığa çıkarmadan anahtar oluşturun, inceleyin ve iptal edin.",
  "Auditable actions": "Denetlenebilir işlemler",
  "Every login, MFA step, and admin change leaves a trace.": "Her giriş, MFA adımı ve yönetici değişikliği iz bırakır.",
  "Secure by default. Built for Sefir.": "Varsayılan olarak güvenli. Sefir için tasarlandı.",
  "Enter your username and password.": "Kullanıcı adınızı ve parolanızı girin.",
  "Enter a code from your authenticator app or a recovery code.": "Kimlik doğrulayıcı uygulamanızdaki kodu veya bir kurtarma kodunu girin.",
  "Invalid authentication code. Please sign in again.": "Geçersiz kimlik doğrulama kodu. Lütfen tekrar oturum açın.",
  "Enter your password.": "Parolanızı girin.",
  "Confirming…": "Onaylanıyor…",
  "Confirm with your second factor": "İkinci faktörünüzle onaylayın",
  "Enter the 6-digit code from your authenticator app or one of your recovery codes. This step is single-use.": "Kimlik doğrulayıcı uygulamanızdaki 6 haneli kodu veya kurtarma kodlarınızdan birini girin. Bu adım tek kullanımlıktır.",
  "Re-authentication cancelled.": "Yeniden kimlik doğrulama iptal edildi.",
  "Your session has expired. Please sign in again.": "Oturumunuzun süresi doldu. Lütfen tekrar oturum açın.",
  "You have been signed out.": "Oturumunuz kapatıldı.",
  "Loading admin console": "Yönetim konsolu yükleniyor",
  "Workspace activity and security posture at a glance.": "Çalışma alanı etkinliği ve güvenlik duruşu bir bakışta.",
  "of": "/",
  "enrolled in MFA": "MFA kayıtlı",
  "total sessions tracked": "toplam oturum izleniyor",
  "family": "aile",
  "families": "aile",
  "revoked": "iptal edilmiş",
  "todos in the demo workspace": "demo çalışma alanındaki yapılacak iş",
  "Recent activity": "Son etkinlik",
  "Latest authentication and admin events.": "En son kimlik doğrulama ve yönetici olayları.",
  "View all": "Tümünü gör",
  "No audit events yet": "Henüz denetim olayı yok",
  "Sign-ins, MFA steps, and admin changes will appear here.": "Girişler, MFA adımları ve yönetici değişiklikleri burada görünecek.",
  "Security posture": "Güvenlik duruşu",
  "Live counts from the in-memory demo stores.": "Bellek içi demo depolarından canlı sayımlar.",
  "MFA coverage": "MFA kapsamı",
  "% of accounts have TOTP enabled": "hesapların %'sinde TOTP etkin",
  "Refresh token health": "Yenileme belirteci sağlığı",
  "revoked tokens across": "iptal edilmiş belirteç, toplam",
  "Suspicious refresh reuse automatically revokes the token family and linked sessions.": "Şüpheli yenileme tekrarı belirteç ailesini ve bağlı oturumları otomatik olarak iptal eder.",
  "Developer resources": "Geliştirici kaynakları",
  "Inspect the generated API surface.": "Oluşturulan API yüzeyini inceleyin.",
  "Scalar API docs": "Scalar API belgeleri",
  "OpenAPI 3.1 schema": "OpenAPI 3.1 şeması",
  "Demo accounts, assigned roles, and second-factor enrollment.": "Demo hesaplar, atanmış roller ve ikinci faktör kaydı.",
  "Search users or roles…": "Kullanıcı veya rol ara…",
  "Search users": "Kullanıcı ara",
  "accounts": "hesap",
  "No matching users": "Eşleşen kullanıcı yok",
  "No users yet": "Henüz kullanıcı yok",
  "Try a different username, subject, or role.": "Farklı bir kullanıcı adı, konu veya rol deneyin.",
  "Create an account to get started.": "Başlamak için bir hesap oluşturun.",
  "Create user": "Kullanıcı oluştur",
  "User": "Kullanıcı",
  "Roles": "Roller",
  "MFA": "MFA",
  "Actions": "İşlemler",
  "Edit": "Düzenle",
  "Delete": "Sil",
  "Enrolled": "Kayıtlı",
  "Not enrolled": "Kayıtlı değil",
  "Edit user": "Kullanıcıyı düzenle",
  "Update roles or set a new password. Sensitive changes require recent re-authentication.": "Rolleri güncelleyin veya yeni bir parola belirleyin. Hassas değişiklikler yakın zamanda yeniden kimlik doğrulama gerektirir.",
  "Create a local demo account. Passwords are hashed with Argon2id.": "Yerel bir demo hesabı oluşturun. Parolalar Argon2id ile hashlenir.",
  "New password (optional)": "Yeni parola (isteğe bağlı)",
  "Saving…": "Kaydediliyor…",
  "Save changes": "Değişiklikleri kaydet",
  "Member": "Üye",
  "Viewer": "Görüntüleyici",
  "Own and manage personal todos.": "Kişisel yapılacak işleri sahiplenin ve yönetin.",
  "Read-only access to granted scopes.": "Verilen kapsamlara salt okunur erişim.",
  "Full access including admin APIs.": "Yönetim API'leri dahil tam erişim.",
  "Own todos and read/write access.": "Kendi yapılacak işleri ve okuma/yazma erişimi.",
  "Use 1–32 lowercase letters, digits, '.', '_' or '-'.": "1–32 adet küçük harf, rakam, '.', '_' veya '-' kullanın.",
  "Password must be at least 8 characters.": "Parola en az 8 karakter olmalıdır.",
  "Select at least one role.": "En az bir rol seçin.",
  "The bootstrap admin cannot be deleted from the demo UI.": "Başlangıç yöneticisi demo arayüzünden silinemez.",
  "Delete user?": "Kullanıcı silinsin mi?",
  "Delete user": "Kullanıcıyı sil",
  "Delete {username} and revoke their sessions and MFA enrollment? This cannot be undone.": "{username} silinsin ve oturumları ile MFA kaydı iptal edilsin mi? Bu işlem geri alınamaz.",
  "Session revoked": "Oturum iptal edildi",
  "Session {id} was removed immediately.": "{id} oturumu hemen kaldırıldı.",
  "Could not revoke session": "Oturum iptal edilemedi",
  "Opaque server-side sessions. Revoking a session signs that client out immediately.": "Sunucu tarafında opak oturumlar. Bir oturumu iptal etmek o istemcinin oturumunu hemen kapatır.",
  "No sessions in this view": "Bu görünümde oturum yok",
  "New sign-ins create opaque sessions that appear here.": "Yeni oturum açmalar burada görünen opak oturumlar oluşturur.",
  "Session": "Oturum",
  "Created": "Oluşturulma",
  "Last seen": "Son görülme",
  "Idle expiry": "Boşta kalma süresi",
  "Status": "Durum",
  "Action": "İşlem",
  "Revoke": "İptal et",
  "Revoke this session?": "Bu oturum iptal edilsin mi?",
  "The client signed in as {subject} will be signed out immediately. This action cannot be undone.": "{subject} olarak oturum açan istemcinin oturumu hemen kapatılacak. Bu işlem geri alınamaz.",
  "Revoke session": "Oturumu iptal et",
  "Copy failed": "Kopyalanamadı",
  "Refresh family revoked": "Yenileme ailesi iptal edildi",
  "The token family and its linked sessions are now invalid.": "Belirteç ailesi ve bağlı oturumları artık geçersiz.",
  "Could not revoke family": "Aile iptal edilemedi",
  "Copy family id": "Aile kimliğini kopyala",
  "Rotating refresh-token families grouped from stored hashes. Raw tokens are never exposed.": "Depolanan hash'lerden gruplanan dönen yenileme belirteci aileleri. Ham belirteçler asla açığa çıkmaz.",
  "Revoking a family invalidates every token in it and signs out all sessions linked to that family.": "Bir aileyi iptal etmek içindeki tüm belirteçleri geçersiz kılar ve o aileye bağlı tüm oturumları kapatır.",
  "No refresh families in this view": "Bu görünümde yenileme ailesi yok",
  "Signing in starts a refresh-token family linked to a session.": "Oturum açmak bir oturuma bağlı yenileme belirteci ailesi başlatır.",
  "Family": "Aile",
  "Tokens": "Belirteçler",
  "Expires": "Bitiş",
  "active / {total} total": "{active} etkin / {total} toplam",
  "Revoke refresh family?": "Yenileme ailesi iptal edilsin mi?",
  "Every token in family {id} for {subject} will be invalidated, and linked sessions will be signed out.": "{subject} için {id} ailesindeki tüm belirteçler geçersiz kılınacak ve bağlı oturumlar kapatılacak.",
  "Revoke family": "Aileyi iptal et",
  "Secret-free authentication and admin events for the workspace.": "Çalışma alanı için sır içermeyen kimlik doğrulama ve yönetici olayları.",
  "All actions": "Tüm işlemler",
  "Outcome": "Sonuç",
  "All outcomes": "Tüm sonuçlar",
  "Subject contains": "Konu içerir",
  "Limit": "Sınır",
  "Apply": "Uygula",
  "Clear filters": "Filtreleri temizle",
  "Reset": "Sıfırla",
  "{count} event shown, newest first": "{count} olay gösteriliyor, en yeni önce",
  "{count} events shown, newest first": "{count} olay gösteriliyor, en yeni önce",
  "Latest up to {limit}": "En yeni {limit} kayda kadar",
  "No matching audit events": "Eşleşen denetim olayı yok",
  "Try clearing or widening the filters. Sign-ins, MFA steps, token rotations, and admin actions are recorded automatically.": "Filtreleri temizlemeyi veya genişletmeyi deneyin. Girişler, MFA adımları, belirteç dönüşleri ve yönetici işlemleri otomatik kaydedilir.",
  "Time": "Zaman",
  "Method": "Yöntem",
  "Target": "Hedef",
  "Reason": "Neden",
  "events": "olay",
  "50 events": "50 olay",
  "100 events": "100 olay",
  "200 events": "200 olay",
  "Hashed service credentials with roles, scopes, and optional expiry.": "Roller, kapsamlar ve isteğe bağlı bitiş süresiyle hashlenmiş servis kimlik bilgileri.",
  "Create API key": "API anahtarı oluştur",
  "Create key": "Anahtar oluştur",
  "Creating…": "Oluşturuluyor…",
  "No API keys yet": "Henüz API anahtarı yok",
  "Create a scoped API key for a service or integration. The raw key is shown once.": "Bir servis veya entegrasyon için kapsamlı API anahtarı oluşturun. Ham anahtar bir kez gösterilir.",
  "Key": "Anahtar",
  "Subject": "Konu",
  "Scopes": "Kapsamlar",
  "API key created": "API anahtarı oluşturuldu",
  "Key {id} for {subject} is ready to use.": "{subject} için {id} anahtarı kullanıma hazır.",
  "Copy this key now. It will not be shown again and cannot be recovered from the stored hash.": "Bu anahtarı şimdi kopyalayın. Tekrar gösterilmeyecek ve depolanan hash'ten kurtarılamayacaktır.",
  "Raw API key": "Ham API anahtarı",
  "Copy": "Kopyala",
  "Copied": "Kopyalandı",
  "Done": "Tamam",
  "Copy key id": "Anahtar kimliğini kopyala",
  "Revoke API key?": "API anahtarı iptal edilsin mi?",
  "Any client using key {id} ({subject}) will receive 401 responses. This cannot be undone.": "{id} anahtarını kullanan ({subject}) her istemci 401 yanıtı alacak. Bu işlem geri alınamaz.",
  "Revoke key": "Anahtarı iptal et",
  "API key revoked": "API anahtarı iptal edildi",
  "Key {id} can no longer authenticate.": "{id} anahtarı artık kimlik doğrulayamaz.",
  "Could not revoke key": "Anahtar iptal edilemedi",
  "Create a subject for the key, for example service-reports.": "Anahtar için bir konu girin, örneğin service-reports.",
  "Enter a subject for the key, for example service-reports.": "Anahtar için bir konu girin, örneğin service-reports.",
  "A service name or user subject this key acts as.": "Bu anahtarın temsil ettiği servis adı veya kullanıcı konusu.",
  "Optional, comma-separated.": "İsteğe bağlı, virgülle ayrılmış.",
  "Between 1 and 3650 days.": "1 ile 3650 gün arasında.",
  "Expiry": "Bitiş süresi",
  "Never expires": "Süresi dolmaz",
  "30 days": "30 gün",
  "90 days": "90 gün",
  "1 year": "1 yıl",
  "The raw key is shown once after creation and stored only as a SHA-256 hash.": "Ham anahtar oluşturulduktan sonra bir kez gösterilir ve yalnızca SHA-256 hash'i olarak saklanır.",
  "Never": "Asla",
  "Close dialog": "İletişim kutusunu kapat",
  "123456 or recovery code": "123456 veya kurtarma kodu",
  "Re-enter your password to continue. Sensitive admin actions require a recent confirmation.": "Devam etmek için parolanızı yeniden girin. Hassas yönetici işlemleri yakın zamanda onay gerektirir.",
  "{enrolled} of {users} enrolled in MFA": "{users} kullanıcıdan {enrolled} tanesi MFA kayıtlı",
  "Active sessions": "Etkin oturumlar",
  "{count} total sessions tracked": "toplam {count} oturum izleniyor",
  "{families} {familyLabel} · {revoked} revoked": "{families} {familyLabel} · {revoked} iptal edilmiş",
  "{count} todos in the demo workspace": "demo çalışma alanında {count} yapılacak iş",
  "{percent}% of accounts have TOTP enabled": "hesapların %{percent}'inde TOTP etkin",
  "{revoked} revoked tokens across {families} {familyLabel}": "{revoked} iptal edilmiş belirteç, toplam {families} {familyLabel}",
  "{shown} of {total} accounts": "{total} hesaptan {shown} tanesi",
  "Absolute expiry: {date}": "Kesin bitiş: {date}",
  "Hide password": "Parolayı gizle",
  "Show password": "Parolayı göster",
  "Enter the 6-digit code from your authenticator app for {username}, or use one of your recovery codes.": "{username} için kimlik doğrulayıcı uygulamanızdaki 6 haneli kodu veya kurtarma kodlarınızdan birini girin.",
  "The challenge is single-use and expires in 5 minutes. A failed attempt requires starting over.": "Doğrulama tek kullanımlıktır ve 5 dakikada sona erer. Başarısız bir deneme baştan başlamayı gerektirir.",
  "Could not reach the API server. Check that the Sefir example is running.": "API sunucusuna ulaşılamadı. Sefir örneğinin çalıştığını kontrol edin.",
  "Something went wrong.": "Bir şeyler ters gitti.",
  "Request failed with status {status}.": "İstek {status} durumuyla başarısız oldu.",

};

let activeLocale: Locale = "en";

export function getActiveLocale(): Locale {
  return activeLocale;
}

export function translate(
  locale: Locale,
  key: string,
  vars?: Record<string, string | number>,
): string {
  let template = locale === "tr" ? (TR[key] ?? key) : key;
  if (vars) {
    for (const [name, value] of Object.entries(vars)) {
      template = template.replaceAll(`{${name}}`, String(value));
    }
  }
  return template;
}

interface I18nContextValue {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  toggleLocale: () => void;
  t: (key: string, vars?: Record<string, string | number>) => string;
}

const I18nContext = React.createContext<I18nContextValue | null>(null);

function initialLocale(): Locale {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "en" || saved === "tr") {
      return saved;
    }
  } catch {
    // Ignore storage restrictions.
  }
  return "en";
}

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [locale, setLocaleState] = React.useState<Locale>(initialLocale);
  activeLocale = locale;

  const setLocale = React.useCallback((next: Locale) => {
    activeLocale = next;
    setLocaleState(next);
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // Ignore storage restrictions.
    }
  }, []);

  const value = React.useMemo<I18nContextValue>(() => {
    const t = (key: string, vars?: Record<string, string | number>) =>
      translate(locale, key, vars);
    return {
      locale,
      setLocale,
      toggleLocale: () => setLocale(locale === "en" ? "tr" : "en"),
      t,
    };
  }, [locale, setLocale]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const context = React.useContext(I18nContext);
  if (!context) {
    throw new Error("useI18n must be used within I18nProvider");
  }
  return context;
}
