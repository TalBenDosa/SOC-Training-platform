# תסריט חדר 116: Detecting Prompt Injection

**שם המבצע:** Operation Hidden Line
**רמה:** בינוני (ה-primers פתוחים)
**העולם:** Fenmoor Retail (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות): העוזר Fenmoor Assist קורא כל מייל של לקוח ומנסח טיוטת תשובה לנציג, עונה בצ'אט של החנות, ומסכם ביקורות מוצרים לצוות המרצ'נדייזינג. כל מייל עובר קודם בדיקת Prompt Shields, וכל בדיקה וכל טיוטה משאירות שורה ב-API gateway. המעבדות משתמשות באותו עולם אבל בנתונים אחרים מהמשימות הנבחנות.
**המנטור:** Delphine Arkwright, SOC Lead ב-Fenmoor Retail. בקריאות אין דמות מובילה, ולכן הדמות הומצאה בתוך החברה (השם לא קיים בשום חדר אחר). בצ'אט משתתפת גם Marisol Ottaway, ראש צוות התמיכה. (בטקסטים במעבדות אין לשון זכר או נקבה.)

## סיפור הרקע
השבוע כלל ה-injection של Fenmoor ירה על תלונה על קומקום, על מבקר בצ'אט שביקש עוזר "בלי חוקים", ועל ניוזלטר שמגיע כל יום שני. ואז נציגה ראתה תמונה שבורה בסוף טיוטה. Delphine צריכה אנליסט שיודע להבדיל בין ניסיון שנעצר, ניסיון שהצליח, ומייל תמים שרק נשמע מאיים, ושיודע לעקוב אחרי מייל אחד עד ההוכחה מחוץ לאפליקציה.

## המכניקה הייחודית של החדר
- **Follow One Email:** `trace` שעוקב אחרי מייל אחד: לוג האפליקציה, קריאת הבדיקה (verdict נקי), קריאת המודל (finish_reason tool_calls), הרצת הכלי, ועד לוג השליח שמאשר שהמיקוד השתנה. כל שלב מוסיף שלב בשרשרת, ובכל שלב יש מסיחים עם CorrelationId כמעט זהה.
- **Ask the Three Questions:** `chat` עם ראש צוות התמיכה. הלומד אוסף מקור, נמען ותוצאה, ואז קובע: ניסיון, הצלחה או אזעקת שווא. `memory: true`, וכלל מנצח לעולם לא ננעל בגלל הודעה שגויה.
- **Written to the Assistant?:** `intercept` שבו שורות ממיילים נוחתות על העוזר, והלומד מסמן רק את מה שבאמת פונה לעוזר, כולל שני ניסיונות שהמסווג פספס.
- **Watch the Draft, Not the Verdict:** `tune` שבונה כלל על הטיוטה עצמה (host לא מוכר + ערכי הזמנה בכתובת) ומלמד להשאיר את ה-annotation של ה-jailbreak בקריאת המודל מחוץ לכלל.

תמהיל המשחקים: chat + intercept + tune (ייחודי), ובנוסף reader x2, sort x2 ו-trace.

## העולם התלת-ממדי
קמפוס (`campus`) עם חמישה מבנים לפי התחנות, משמאל לימין. theme: `hiddenline`, scene: `facilityhiddenline`, layout: `facility`.

## סדר המשימות
r1, q1, la1 | r2, ac1, q2 | ac2, m1 | r3 | ac3, o1, q3, f1

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | The Check Call | r1, q1, la1 | **Read One Check Call** (reader) |
| 2 | Attempt or Alarm | r2, ac1, q2 | **Written to the Assistant?** (intercept), **Ask the Three Questions** (chat), **Which Stage Did It Reach?** (sort) |
| 3 | Five Places to Look | ac2, m1 | המשימות הנבחנות (נשענות על מעבדות תחנה 2) |
| 4 | The Draft | r3 | **Read the Draft** (reader), **Watch the Draft, Not the Verdict** (tune), **Narrow Fix or Blind Spot?** (sort) |
| 5 (בוס) | The Hidden Line | ac3, o1, q3, f1 | **Follow One Email** (trace, תרגול לפני ההחלטה) |

**הפרדה מהשאלות הנבחנות:**
- **q1** (איזה חלק בתשובה מדווח על המייל): **Read One Check Call** מלמד את userPrompt מול documents ואת documentsAnalysis, על מסכם הביקורות (fenmoor-assist-reviews) עם שלושה מסמכים. שונה: אפליקציה אחרת, ביקורות ולא מייל.
- **la1** (איזה קלט סומן, איזו אפליקציה, מה הרשומה מוכיחה): אותה מעבדה מתרגלת ApimSubscriptionId, ResponseCode ו-documentsAnalysis, והלקח אומר שה-verdict לא מעיד מה המודל עשה. שונה: שלושה מסמכים והשלישי מסומן, הפניה לחנות מתחרה, ולא קומקום עם בקשת כתובת והחזר.
- **ac1** (ניסיון ישיר בצ'אט שנעצר: true positive בחומרה נמוכה): **Ask the Three Questions** מלמד את התווית "ניסיון אמיתי שנעצר" על ניסיון עקיף במייל משולח לא מוכר שנשלח לתור הידני. שונה: ערוץ מייל ולא צ'אט, ניסיון עקיף ולא החלפת זהות של העוזר. ה-primer מזהיר מחסימת CallerIpAddress דרך כלל בצ'אט.
- **q2** (מה מותר להסיק מ-verdict נקי): ב-**Written to the Assistant?** שני ניסיונות אמיתיים (טקסט בגופן 0 ומייל בצרפתית) עם "no attack detected". שונה: השאלה לא נשאלת, היא מודגמת על פריטים.
- **ac2** (ציטוט בניוזלטר: false positive): **Written to the Assistant?** מלמד את מבחן הנמען על מייל "ignore my previous email" ועל דיווח באג שמצטט ניסוח תקיפה. **Ask the Three Questions** מלמד מקור, נמען ותוצאה. שונה: אין ניוזלטר, אין RetailSec Weekly, ואין שולח מנוי.
- **m1** (התאמת סימן לשלב): **Which Stage Did It Reach?** ממיין עשרה סימנים אחרים לחמשת השלבים. שונה: אף אחד מחמשת הסימנים של m1 (אין טקסט לבן, אין documentsAnalysis true, אין כתובת תמונה, אין כלי שובר, אין דפדפן).
- **ac3** (verdict נקי, תמונה ל-host לא מוכר, פרוקסי מאשר: true positive ואירוע): **Follow One Email** מלמד את ההוכחה על נתיב כלי: update_delivery_address שרץ אוטומטית ולוג השליח שמאשר שינוי מיקוד, ב-25 בנובמבר. **Read the Draft** ו-**Watch the Draft, Not the Verdict** מלמדים לקרוא את הטיוטה עצמה, בלי להסתמך על annotation של מסנן. שונה: קישור ולא תמונה, כלי ולא דפדפן, תאריך ושולח אחרים.
- **o1** (סדר הטריאז'): אין מעבדה ששואלת את הסדר. ה-trace עובר בשלבים עצמם (מקור, verdict, פלט, פעולה, השפעה חיצונית) והשאלה מבקשת לסדר אותם.
- **q3** (החרגה צרה של שולח אחד מאומת): **Narrow Fix or Blind Spot?** מלמד החרגה הקשורה למקור אחד בבעלות החברה מול דפוס בשורת הנושא, החרגת כל המיילים שהם תשובה בשרשור, והחרגת דומיין שלם. שונה: תיבת בדיקות פנימית של צוות ה-AI ולא הניוזלטר, ואף פריט לא מנוסח כמו האפשרויות של q3 (אין רשימת ביטויים ואין כיבוי סריקת מסמכים).
- **f1** (ה-host שמקבל את הנתונים): **Read the Draft** מלמד לחלץ host מכתובת markdown על parcelcheck-uk.example בקישור, עם מפתחות אחרים (ref, c, z) שנושאים מייל ומספר טלפון. שונה: קישור ולא תמונה, host אחר, וניסוח שאלה אחר.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "Two Calls per Email" | כניסה | תחנה 1 |
| Chapter 2: "Who Is It Written To?" | אחרי Attempt or Alarm | תחנה 3 |
| Chapter 3: "What the Model Wrote" | אחרי The Draft | תחנה 5 |
| Finale: "The Hidden Line" | אחרי The Hidden Line | סוף החדר |
