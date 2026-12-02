# YUKNOVA — To‘lov tizimlarini ulash bo‘yicha xaridor qo‘llanmasi

Ushbu hujjat YUKNOVA loyihasini sotib oladigan tomon uchun tayyorlangan. Hozircha Click, Payme, Uzcard yoki Humo bilan faol merchant integratsiyasi yo‘q. Merchant shartnomasi va maxfiy kalitlar loyiha xaridori tomonidan rasmiylashtiriladi.

## 1. Amaldagi biznes qoidasi

- Xizmat haqi: har bir tomon uchun 10 000 so‘m / tonna.
- Yuk egasi yukni joylashtirish jarayonida o‘z xizmat haqini to‘laydi.
- Haydovchi yukni qabul qilish jarayonida o‘z xizmat haqini to‘laydi.
- Misol: 5 tonna yuk uchun yuk egasi 50 000 so‘m, haydovchi 50 000 so‘m to‘laydi.
- To‘lov tasdiqlanmaguncha tegishli amal bajarilgan deb hisoblanmasligi kerak.

Hisoblash formulasi: `fee = round(tonna * FEE_PER_TONNA)`.

## 2. Xaridor bajaradigan ishlar

1. O‘z yuridik shaxsi yoki tadbirkorligi nomidan merchant hisob ochish.
2. Tanlangan provayder bilan shartnoma va texnik ulanishni rasmiylashtirish.
3. Test (sandbox) va production kalitlarini olish.
4. Kalitlarni faqat backend serverining Render Environment bo‘limiga kiritish.
5. Provayderning callback/webhook manzilini YUKNOVA API domeniga sozlash.
6. Sandbox sinovlaridan keyin production rejimini yoqish.

API kalitlarini frontend HTML/JavaScript ichiga yozmang va GitHub'ga joylamang.

## 3. Tavsiya etilgan Render Environment o‘zgaruvchilari

Quyidagi nomlar integratsiya uchun tavsiya etilgan konfiguratsiya kalitlari; hozircha ular mavjud faol to‘lovni anglatmaydi.

- `PAYMENT_PROVIDER`: `none`, `click`, `payme` yoki keyinchalik qo‘shiladigan provayder.
- `PAYMENT_MODE`: `sandbox` yoki `production`.
- `PAYMENT_CURRENCY`: `UZS`.
- `CLICK_MERCHANT_ID`
- `CLICK_SERVICE_ID`
- `CLICK_SECRET_KEY`
- `PAYME_MERCHANT_ID`
- `PAYME_SECRET_KEY`
- `PAYMENT_CALLBACK_BASE_URL`: masalan, `https://api.yuknova.uz`.

Faqat tanlangan provayderga tegishli kalitlar to‘ldiriladi. Maxfiy qiymatlar hech qachon mijozga yuboriladigan HTML/JS ichida saqlanmaydi.

## 4. Backend integratsiya talablari

Har bir to‘lov uchun backend quyidagi ma’lumotlarni saqlashi kerak:

- noyob `payment_id` va provayder tranzaksiya identifikatori;
- yuk identifikatori;
- to‘lovchi roli: `owner` yoki `driver`;
- summa (UZS), valyuta va xizmat haqi hisoblangan tonna;
- holat: `pending`, `paid`, `failed`, `cancelled` yoki `refunded`;
- yaratilgan va tasdiqlangan vaqt.

Tavsiya etilgan API oqimi:

1. `POST /payments/create` — server yuk, foydalanuvchi roli va summani tekshiradi; summani brauzerdan kelgan qiymatga ishonib olmaydi.
2. Backend provayderda to‘lov sessiyasini yaratadi va foydalanuvchiga to‘lov sahifasi URL manzilini qaytaradi.
3. Provayder serverdan-serverga callback yuboradi.
4. `POST /payments/callback/{provider}` — imzo/autentifikatsiya, merchant, summa, valyuta va tranzaksiya holatini tekshiradi.
5. Callback takror kelganda ikki marta hisobga olinmasligi uchun idempotent ishlaydi.
6. Faqat haqiqiy va tekshirilgan muvaffaqiyatli callback kelgach to‘lov `paid` bo‘ladi va tegishli yuk amali ochiladi.

Frontend'dan kelgan `success=true` yoki qaytish sahifasi to‘lov tasdig‘i hisoblanmaydi.

## 5. Qabul sinovlari

- Yuk egasi 5 tonna yuk joylashtirsa, uning to‘lovi 50 000 UZS bo‘lishi.
- Haydovchi shu yukni qabul qilganda, uning alohida to‘lovi 50 000 UZS bo‘lishi.
- To‘lov muvaffaqiyatsiz bo‘lsa, yuk amali ochilmasligi.
- Noto‘g‘ri imzo, noto‘g‘ri summa yoki boshqa valyuta bilan kelgan callback rad etilishi.
- Takroriy callback ikkinchi marta to‘lov yozmasligi.
- Bekor qilish va qaytarish holatlari provayder qoidalariga muvofiq qayd etilishi.

## 6. Provayder hujjatlari

- CLICK Merchant: https://merchant.click.uz/
- Payme Business: https://business.payme.uz/
- Payme Merchant API: https://developer.help.paycom.uz/protokol-merchant-api/

Uzcard/Humo ekvayring provayderi bilan shartnoma tuzilgach, aynan o‘sha provayderning amaldagi API hujjatlari asosida adapter qo‘shiladi.

## 7. Sotuvdagi holatni to‘g‘ri taqdim etish

YUKNOVA'da xizmat haqi qoidasi va integratsiya talablari hujjatlashtirilgan. Merchant shartnomalari, API kalitlari, real tranzaksiyalar va production callback sinovlari xaridor tomonidan bajarilishi kerak. Ushbu hujjat to‘lov integratsiyasi mavjud yoki ishga tushgan degani emas.
