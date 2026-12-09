# mail-assistant-bff

Mail Asistanı'nın BFF katmanı (Java 17, Spring Boot 3). UI'dan gelen her isteği
yetkilendirir, denetim kaydını yazar ve ancak ondan sonra backend'e iletir.

## Her istekte yapılan kontroller

1. **Windows kimliği (Kerberos/SPNEGO):** kullanıcı adı tarayıcıdan değil, alan
   denetleyicisinin imzaladığı biletten gelir.
2. **Exchange identity token:** `X-Exchange-Identity-Token` başlığındaki JWT doğrulanır.
   - `appctx.amurl` yalnızca `EXCHANGE_METADATA_HOSTS` içindeki host'ları gösterebilir
   - imza, o adresteki metadata belgesinden alınan sertifikayla (x5t eşleşmesi) doğrulanır
   - `exp`/`nbf`, `aud` (add-in URL'i) ve `iss` (Exchange uygulama kimliği) kontrol edilir
3. **Active Directory:** mail adresi ve sicil AD'den okunur; `AD_REQUIRED_GROUP_DN`
   doluysa grup üyeliği aranır.
4. **Kimlik eşleşmesi:** token'daki posta kutusu kimliği (`msexchuid`) ilk kullanımda
   Windows kullanıcısına bağlanır; sonradan başka kullanıcıyla gelirse istek reddedilir.

Kontrollerden biri tutmazsa istek backend'e gitmez ve `DENIED` kaydı yazılır.

## Denetim kaydı (`audit_record`)

İzin verilen her işlem için: zaman, işlem, Windows kullanıcısı, mail, sicil, `msexchuid`,
metadata adresi, token'ın SHA-256 özeti, token geçerlilik aralığı, mail `itemId`, istemci IP.
Token'ın kendisi saklanmaz.

## Uç noktalar

| Yöntem | Yol | Açıklama |
|---|---|---|
| GET | `/api/session` | Kimliği doğrular; kullanıcı adı, mail, sicil döner |
| POST | `/api/summarize` | Maili özetletir |
| POST | `/api/chat` | Mail hakkında soru-cevap |

## Yapılandırma (ortam değişkenleri)

| Değişken | Örnek |
|---|---|
| `EXCHANGE_METADATA_HOSTS` | `mail.sirket.local` |
| `ADDIN_URL_PREFIXES` | `https://mail-assistant.sirket.local/` |
| `UI_ORIGINS` | `https://mail-assistant.sirket.local` |
| `WIA_SERVICE_PRINCIPAL` | `HTTP/bff.sirket.local@SIRKET.LOCAL` |
| `WIA_KEYTAB` | `/etc/mail-assistant/bff.keytab` |
| `AD_URL`, `AD_BASE`, `AD_BIND_DN`, `AD_BIND_PASSWORD` | `ldaps://dc01.sirket.local:636`, `DC=sirket,DC=local` |
| `AD_SICIL_ATTRIBUTE` | `employeeID` (varsayılan) |
| `AD_REQUIRED_GROUP_DN` | isteğe bağlı |
| `BACKEND_URL`, `BACKEND_API_KEY` | `http://be.sirket.local:8082` |
| `AUDIT_DB_URL`, `AUDIT_DB_USER`, `AUDIT_DB_PASSWORD` | kurumsal veritabanı (sürücüsünü `pom.xml`'e ekleyin) |

Kerberos için BFF host adına SPN tanımlanmalı (`setspn -S HTTP/bff.sirket.local <hesap>`),
keytab üretilmeli ve UI ile BFF adresleri istemcilerde "Yerel intranet" bölgesinde olmalıdır.

## Çalıştırma

```bash
mvn test
mvn spring-boot:run                                   # canlı ayarlarla
mvn spring-boot:run -Dspring-boot.run.profiles=dev    # Kerberos/AD/Exchange olmadan, sahte kullanıcı
```

`dev` profili her token'ı kabul eder; yalnızca yerel geliştirme içindir.

## Bilinen sınırlar

- Kerberos yalnızca alan içindeki Outlook masaüstü ve OWA'da çalışır; Outlook mobil desteklenmez.
- Grup kontrolü doğrudan üyeliğe bakar, iç içe grupları çözmez.
- Varsayılan denetim veritabanı gömülü H2'dir; canlıda kurumsal veritabanına alın.
