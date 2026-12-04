# תסריט חדר 119: Unauthorized Data Access Through AI

**שם המבצע:** Operation Need to Know
**רמה:** בינוני (ה-primers פתוחים)
**העולם:** Mirefield Council (העירייה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות), שנתנה לכל העובדים עוזר AI בספטמבר. שנים של שיתוף רופף השאירו אתרים פתוחים לכל הצוות. המעבדות משתמשות באותו עולם אבל באנשים, אתרים, תאריכים וקבצים אחרים מהמשימות הנבחנות.
**המנטור:** Rhiannon Dalby, Information Security Lead (הקריאות לא נותנות שם לדמות מובילה, ולכן הדמות הומצאה בתוך העירייה; השם הפרטי ושם המשפחה לא בשימוש בשום חדר). (בטקסטים במעבדות אין לשון זכר או נקבה.)

## סיפור הרקע
החודש התחיל העוזר לצטט בתשובות שלו קבצים שהשואלים לא היו אמורים לקרוא: תלונת אתיקה נגד חבר מועצה, החלטות של קרן סיוע, כתובות מגורים של חברי מועצה. לפעמים זה עובד אמיתי שהגיע דרך שיתוף רחב מדי, לפעמים זו מדיניות שחסמה את הקריאה, ולפעמים מישהו אחר מחזיק בחשבון. Rhiannon צריכה אנליסט שיודע לעקוב אחרי תשובה עד הקבצים שמהם נבנתה, ולבדוק כל קובץ מול הגישה של מי ששאל.

## המכניקה הייחודית של החדר
- **Trace the Answer to Its Sources:** `portal` (סקין entra) שבו הולכים מתשובה אחת של העוזר לרשומת CopilotInteraction, לרשימת AccessedResources, לתרגום ה-label ID, לאתר שבו הקובץ יושב ולקבוצות של האתר, עד בקשת בדיקה לבעלי האתר.
- **Whose Hands Are on the Account?:** `deduce` שבו חמישה משתמשים חשודים, ורמזים מסבירים חריגה בודדת אצל כל אחד (רוטה לילית, כנס, עונת חיובים, ערב ספירת קולות), עד שנשאר החשבון היחיד שכל ארבע הבדיקות בו חורגות.
- **Name the Control:** `codebreak` על שמות הבקרות והכלים מהקריאה השלישית.

תמהיל המשחקים: portal + deduce + codebreak (ייחודי), ובנוסף reader x3, queue, trace ו-worksheet.

## העולם התלת-ממדי
אולם כרטיסים (`hall`) עם ליבת knot וארבעה כרטיסים לפי התחנות. theme: `needtoknow`, scene: `facilityneedtoknow`, layout: `facility`.

## סדר המשימות
r1, q1, la1 | r2, m1, ac1, ac2 | ac3, f1 | r3, ac4, q2, o1, q3

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | Where the Answer Came From | r1, q1, la1 | **Trace the Answer to Its Sources** (portal), **Read One Assistant Record** (reader) |
| 2 | Who Was Asking | r2, m1, ac1, ac2 | **Read or Blocked?** (reader), **Whose Hands Are on the Account?** (deduce), **Four Alerts, Four Reasons** (queue, תרגול לפני ההחלטה) |
| 3 | The Night Session | ac3, f1 | **From the Assistant to the Open File** (trace, תרגול לפני ה-flag) |
| 4 (בוס) | Closing the Gap | r3, ac4, q2, o1, q3 | **Ffion's Case, Start to Finish** (worksheet), **Name the Control** (codebreak), **Read a Retrieval Log** (reader) |

**הפרדה מהשאלות הנבחנות:**
- **q1** (מה העוזר יכול לקרוא עבור עובד באתר משותף לכולם): **Trace the Answer to Its Sources** מציג כנתונים את קבוצות האתר Members-Standards (Visitors הוא Everyone except external users) ואת UserId של הרשומה, בלי לנסח כלל ובלי להפריך מסיחים. שונה: עובדת אחרת, אתר אחר, תלונת אתיקה ולא עלויות טיפול.
- **la1** (אילו רשומות דורשות בדיקה, מה לגבי טקסט ה-prompt, באיזה שדה מחפשים את אותה שיחה): **Read One Assistant Record** מלמד UserId, AppHost, AccessedResources ו-label ID על רשומה של Declan Forsyth ב-Outlook. ThreadId, Id ו-Messages מופיעים רק כשורות בלי הסבר, ואף מעבדה לא שואלת עליהם או מפריכה אותם.
- **m1** (התאמת תצפית למסקנה): ארבע הבדיקות מתורגלות ב-deduce, PolicyDetails עם Status נכשל ופריט בלי label ID באתר מתויג (קבוצת הבעלים מוצגת כנתון) ב-**Read or Blocked?**, ובעלות מאושרת והתראה של חברת קבוצת בעלים ב-queue. אף מעבדה לא מציגה את הזוגות.
- **ac1** (true positive של פער הרשאות): ה-portal הוא מקרה של פער הרשאות על נתונים אחרים, וה-queue מתרגל את רשימת הפסיקות על שלוש התראות בצורות אחרות (הורדה בסקריפט, מאפיין מחלקה ריק, ביקורת פנימית מאושרת).
- **ac2** (benign true positive של חברת קבוצת הבעלים): התראה q4 ב-queue היא עורכת דין מ-Legal שחברה ב-Elections-Office Owners וקראה קובץ אחד, וכלל אחר (אתר מחוץ למחלקה, לא ספירה בשעה). q3 היא גישה מאושרת של מבקרת פנים. ב-q2 נאמר במפורש שרק המאפיין הריק הפעיל את הכלל.
- **ac3** (הסלמה, חשבון שאולי נגנב): **Whose Hands Are on the Account?** מלמד לשקלל את ארבע הבדיקות על חמישה משתמשים אחרים, ובהם החשוד היחיד שנשאר חורג בשלוש בדיקות בשעות היום (אזור PT, קבצי HR, Legal ו-ICT, 17 שיחות בשעה), אחרי שהרמזים מסבירים את החריגות של האחרים. אין רמז שמנסח את כלל ההחלטה.
- **f1** (איזה מזהה נפתח ישירות מאותה כתובת): **From the Assistant to the Open File** הולך בכיוון ההפוך: מקובץ נתון לפתיחה הישירה שלו, עם מסיח באותו שם ומזהה אחר ופתיחה מוקדמת מהמשרד. Cerys Fanshawe, 16 באוקטובר.
- **ac4** (false positive, הקריאה נחסמה): **Read or Blocked?** מלמד את PolicyDetails ו-Status על פיילוט DLP של Highways ב-2 באוקטובר עם שם מדיניות אחר. כיוונון הכלל לא מוזכר במעבדה.
- **q2** (בקרה שמשנה גישה ולא רק גילוי): **Ffion's Case, Start to Finish** מראה בנתונים שאחרי Restricted Content Discovery הפתיחות הישירות נמשכו, ורק שינוי הקבוצות ו-restricted access control עצרו אותן. אין במעבדות HR או pay bands, ואף מעבדה לא שואלת איזו בקרה לבחור.
- **o1** (סדר הטיפול בתיק): יומן התיק של Ffion מציג פעולות קונקרטיות מתוארכות (רשומה, כתובת, כרטיס ל-Monitoring Officer, הגדרות אתר, שאילתה חוזרת) בניסוח של יומן ולא בניסוח פריטי הסידור. אף מעבדה לא שואלת את הסדר.
- **q3** (חיפוש בלי פילטר בעוזר שנבנה בבית): **Read a Retrieval Log** מראה שתי שאילתות עם פילטר ריק אצל משתמשים אחרים ב-20 באוקטובר. שונה: לא Gareth Pugh ולא תיקי HR.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "Every Answer Has Sources" | כניסה | תחנה 1 |
| Chapter 2: "Same List, Different Stories" | אחרי Where the Answer Came From | תחנה 2 |
| Chapter 3: "After Midnight" | אחרי Who Was Asking | תחנה 3 |
| Finale: "Hidden Is Not Locked" | אחרי Closing the Gap | סוף החדר |
