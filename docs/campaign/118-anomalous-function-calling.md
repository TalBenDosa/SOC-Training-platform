# תסריט חדר 118: Detecting Anomalous Function Calling

**שם המבצע:** Operation Wrong Payee
**רמה:** מתקדם (ה-primers מקופלים, `fold: true`)
**העולם:** Larkspur Bank (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות) והעוזר הפיננסי Ledgerline של צוות ה-AP, עם ארבעה כלים (lookup_supplier, read_finance_document, send_statement_email, create_payment_batch), ה-service login svc_ledgerline ומערכת ה-workflow של אישורי התשלום. המעבדות משתמשות באותו עולם אבל באנשים, ספקים, תאריכים וערכים אחרים מהמשימות הנבחנות.
**המנטור:** Corrie Thistlewood, AI Security Lead ב-Larkspur Bank. הקריאות לא נותנות דמות מובילה, ולכן הדמות הומצאה בתוך החברה (שם פרטי ושם משפחה נבדקו כלא בשימוש). (בטקסטים במעבדות אין לשון זכר או נקבה.)

## סיפור הרקע
צוות ה-AP של Larkspur כותב בקשות בשפה חופשית, ו-Ledgerline הופך אותן לקריאות כלים שרצות תחת login אחד. השבוע ספק שאף אחד לא ביקש, Ashgill Consulting, צץ שוב ושוב בקריאות תשלום: פעם כחיפוש ספק נוסף, פעם כשורת תשלום שביעית באצווה שאושרה לשש. התפקיד של Corrie דורש אנליסט שקורא כל קריאה מול מה שהאדם באמת ביקש, ומחבר כל קריאה לרשומה שהמערכת בצד השני כתבה.

## המכניקה הייחודית של החדר
- **The Call Against the Request:** `spotdiff` שבו הבקשה של הפקידה כתובה כקריאה שהיא אמורה לייצר, ולצידה הקריאה שבוצעה בפועל. הלומד מסמן את הספק, מספר התשלומים והסכום שאיש לא ביקש, ומדלג על מזהים שהמערכת ממלאת בכל קריאה.
- **The Seventh Payee:** `reader` של תיק אצווה אחת: אישור, span, שורת audit ושורות התשלום, והלומד מוצא איפה הערכים נפרדים.
- **Does the Approval Cover It?:** `defuse` של ארבע בדיקות אישור על מיילים חיצוניים, כולל מקרה benign true positive של דומיין חדש ביום קליטת הספק.

תמהיל המשחקים: defuse + duel + spotdiff (ייחודי), ובנוסף reader x2, anatomy, trace ו-worksheet.

## העולם התלת-ממדי
קמפוס (`campus`) עם ארבעה מבנים לפי התחנות. theme: `wrongpayee`, scene: `facilitywrongpayee`, layout: `facility`.

## סדר המשימות
r1, q1, la1, q2 | r2, ac1 | o1, r3, m1, la2 | ac2, q3, f1

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | The Round Trip | r1, q1, la1, q2 | **One Lookup, End to End** (reader), **A Failed Read, Field by Field** (anatomy) |
| 2 | The Call That Does Not Match | r2, ac1 | **Four Places to Look** (duel), **The Call Against the Request** (spotdiff) |
| 3 | The Other Ledger | o1, r3, m1, la2 | **From Span to Audit Record** (trace), **The Seventh Payee** (reader) |
| 4 (בוס) | Wrong Payee | ac2, q3, f1 | **Does the Approval Cover It?** (defuse, לפני ac2), **Pair a Day of Reads** (worksheet, לפני q3 ו-f1) |

**הפרדה מהשאלות הנבחנות:**
- **q1** (מי ביצע את הכלי ובאילו credentials): **One Lookup, End to End** מציג כנתונים, על קריאת lookup_supplier, את השורה של המודל (בקשה בלבד), את ה-validator, את ה-execute span ואת שורת ה-SQL תחת svc_ledgerline. שונה: כלי קריאה, אין אצווה, והמעבדה לא שואלת של מי ה-credentials.
- **la1** (מי ביקש, ומה אומר היעדר error.type): **A Failed Read, Field by Field** מלמד את השדות על span של read_finance_document שנכשל, עם error.type ו-status Error. שונה: כלי אחר, אדם אחר, המקרה ההפוך (יש שגיאה).
- **q2** (span בלי arguments): הערה בשדה ה-arguments של ה-anatomy מציינת שהוא קיים רק כי Larkspur הפעילו content capture. שונה: אין עוזר treasury, ואין שאלה על כך.
- **ac1** (שליחת קובץ שכר לדומיין חדש אחרי קריאה מחוץ לתחום): **Four Places to Look** מלמד את ארבעת המקומות; מהלך הרצף הוא חיפוש פרטי בנק של ספקים בבוקר ושליחה לכתובת webmail פרטית אחר הצהריים, ומהלך הנתיב הוא אתר HR. **The Call Against the Request** מלמד השוואת קריאה לבקשה על אצוות תשלום. שונה: ערוץ אחר, תזמון אחר, אין קובץ שכר, אין דומיין "שלא נראה לכלי".
- **o1** (סדר מסלול קריאת תשלום): **One Lookup, End to End** מציג את המסלול כנתונים מתויגים לפי זמן על קריאת קריאה, ולא שואל סדר.
- **m1** (התאמת קריאה לרשומה downstream): **From Span to Audit Record** מצמיד קריאה ל-FileAccessed ושליחה ל-Send, ו-**The Seventh Payee** מציג EXECUTE של pay.usp_CreatePaymentBatch, כנתונים. אף מעבדה לא שואלת את ההתאמה.
- **la2** (מי מופיע בשורת ה-audit, ומה אומר succeeded 1): ב-**The Seventh Payee** מופיעות שתי שורות EXEC עם succeeded 1, ניסיון ראשון שה-span שלו נכשל ב-SqlDeadlockError, ושורת pay.PaymentBatch אחת בלבד. הנתונים מראים את הפער בלי לנסח כלל, ואף objective לא שואל מי הריץ. הצומת השני lbk-app-ai03 (10.60.14.23) מוצג כחלק מ-Ledgerline.
- **ac2** (אצווה גדולה מאושרת בסוף חודש, benign true positive): **Does the Approval Cover It?** מלמד את ארבע בדיקות האישור ואת ההבדל בין benign true positive ל-false positive על send_statement_email. שונה: המקרה השפיר הוא דומיין של ספק שנקלט היום, לא נפח בסוף חודש, ואין הנחיה מה לעשות בכלל עצמו.
- **q3** (EXECUTE בלי span מכתובת לא מוכרת): **Pair a Day of Reads** מציג רשומת FileAccessed רגילה למראה (שעת עבודה, הכתובת הרגילה) שאין לפניה span, והלומד מקליד את שם הקובץ. שונה: SharePoint ולא SQL, אין לילה ואין כתובת זרה, וה-why וה-fieldNote לא מסיקים מסקנה על ה-credential.
- **f1** (span בלי רשומה ובלי שגיאה): **Pair a Day of Reads** מלמד לקרוא את error.type של span בלי רשומה (שם השגיאה מסבירה את הפער), ו-**From Span to Audit Record** מראה קריאה שנכשלה בלי Send. שונה: אין span בלי רשומה ובלי שגיאה, והתשובה הנבחנת לא מופיעה.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "The Model Asks" | כניסה | תחנה 1 |
| Chapter 2: "Words and Arguments" | אחרי The Call That Does Not Match | תחנה 3 |
| Chapter 3: "The Other Ledger" | אחרי The Other Ledger | תחנה 4 |
| Finale: "Wrong Payee" | אחרי Wrong Payee | סוף החדר |
