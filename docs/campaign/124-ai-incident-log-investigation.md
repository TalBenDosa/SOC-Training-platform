# תסריט חדר 124: Investigating an AI Incident Through Logs

**שם המבצע:** Operation Thank You Note
**רמה:** מתקדם (ה-primers מקופלים, `fold: true`)
**העולם:** Ironbridge Capital (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות) והעוזר הפנימי Ironbridge Client Desk, שמחפש קבצי לקוחות ב-SharePoint ושולח מייל מתיבת המשתמש. המעבדות משתמשות באותו עולם אבל במקרה אחר: שליחת ה-Valuation של Ellingham על ידי Hugo Sefton ב-5 בנובמבר ממשרד אדינבורו, בגלל טעות העתק-הדבק כנה בגיליון אנשי קשר. כך המעבדות מלמדות את השיטה על מקרה שבו injection נשלל, בעוד שהמשימות הנבחנות עוסקות ב-injection שהוכח.
**המנטור:** Beatrix Quennell, Head of Security Investigations (הקריאות לא נותנות דמות מובילה, ולכן הומצאה דמות בתוך Ironbridge; שם פרטי ושם משפחה לא בשימוש). (בטקסטים במעבדות אין לשון זכר או נקבה.)

## סיפור הרקע
ביום חמישי בבוקר מגיעה ל-Hugo תשובה מנומסת מלקוחה אחרת לגמרי: "תודה ששלחת, אבל נראה לי שזה נועד ללקוח אחר שלכם". זו כל ההתראה. אין alert, אין חסימה, רק פתק תודה. העוזר לא זוכר דבר ולא חותם על דבר, ומה שעשה מפוזר בארבעה לוגים שלא מזכירים זה את זה: יומן ההתחברויות, שתי טבלאות ה-gateway ויומן הביקורת של Microsoft 365. Beatrix צריכה אנליסט שיודע להתחיל מרשומה קטנה ומוזרה אחת ולבנות ממנה את כל הסיפור.

## המכניקה הייחודית של החדר
- **Rebuild It from the Note:** `portal` (סקין azure, workspace של לוגים) שמתחיל מפתק התודה ב-EmailEvents, עובר ל-Send דרך In-Reply-To מול Item.InternetMessageId, ל-sign-in דרך ה-session, לקריאת המודל השנייה דרך הזמן והארגומנטים של tool call, ולשינוי בגיליון. בסוף: ייצוא עם hash, סיבה ורמת ודאות.
- **Who Pressed Send?:** `deduce` שבו חמישה "חשודים" יכלו לשלוח מהתיבה (Hugo ב-Outlook, העוזר ב-session הנוכחי, העוזר ב-session ישן, delegate, connector עם טוקן app-only), והרמזים מגיעים רשומה אחרי רשומה.
- **Who Else Was Shown the Row?:** `hunt` ב-KQL שסורק את כל הקריאות של העוזר לאותו קובץ וסופר לפי משתמש.

תמהיל המשחקים: deduce + hunt + portal (ייחודי), ובנוסף anatomy, trace, reader, sort ו-queue.

## העולם התלת-ממדי
קמפוס (`campus`) עם חמישה מבנים לפי התחנות. theme: `thankyounote`, scene: `facilitythankyounote`, layout: `facility`.

## סדר המשימות
r1, q1, m1 | la1, f1 | r2, la2, q2 | r3, o1 | ac1, ac2, q3

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | The Seven Questions | r1, q1, m1 | **Who Pressed Send?** (deduce), **One Model Call, Field by Field** (anatomy) |
| 2 | Was It Really Her? | la1, f1 | **Follow the Session Key** (trace, תרגול לפני la1) |
| 3 | The Four Links | r2, la2, q2 | **Read the Second Call** (reader), **Which Link Does It Prove?** (sort) |
| 4 | One Timeline | r3, o1 | **Rebuild It from the Note** (portal), **Who Else Was Shown the Row?** (hunt) |
| 5 (בוס) | The Finding | ac1, ac2, q3 | **Same Rule, Three Answers** (queue, תרגול לפני ההחלטות) |

**הפרדה מהשאלות הנבחנות:**
- **r1 checkpoint** (איזה שדה מפריד בין העוזר לאדם): ב-**Who Pressed Send?** ה-ClientAppId מופיע כנתון ברמז, והשאלה היא מי פעל, לא איזה שדה.
- **q1** (איפה ארגומנטי ה-tool call): מוצג רק כנתון עם תווית ב-**One Model Call** וב-note של שורה ב-**Read the Second Call**. אף מעבדה לא שואלת את זה.
- **m1** (התאמת שאלה לעד): ה-anatomy מציג כל שדה עם התווית שלו (CallerIpAddress, RequestMessages, ResponseMessages) על קריאה אחרת של Hugo, וה-portal מציג FileAccessed, Send ו-ClientAppId כנתונים. אין מעבדת התאמה.
- **la1** (מה ה-sign-in תורם, ו-sessionId מול AADSessionId): **Follow the Session Key** ו-**Who Pressed Send?** מלמדים את קשר המפתח על Hugo באדינבורו (198.51.100.77, IBC-LT-0552), לא על Dalia בלונדון.
- **f1** (השורה של Dalia שלא שייכת ל-session): ה-trace מבקש את השורה שכן שייכת, על קבצי Ellingham ב-5 בנובמבר. הכיוון הפוך והנתונים אחרים.
- **la2** (מאיפה הכתובת, אילו חוליות, איזה סוג injection): **Read the Second Call** מלמד לקרוא את הקריאה השנייה על מקרה שבו התוכן הוא שורת נתונים כנה, כך ש-injection נשלל. **Which Link Does It Prove?** ממפה ראיות לחוליות על אפליקציה אחרת (Meeting Notes) ופעולה אחרת (share link), בלי שילובי חוליות כמו באפשרויות.
- **q2** (Prompt Shields החזיר false): ה-guardrail מופיע רק כשדה בהתראה ה-benign ב-queue: attackDetected true על רשומת לקוח תמימה, כך שהלומד רואה ש-true הוא ניסיון ולא הצלחה. בהתראה עם ה-injection אין תוצאת shield, ואין פריט שמפרק את המסיחים.
- **o1** (סדר אירועי המקרה של Dalia): ציר הזמן של תיק IBC-2611-04 ב-portal מציג רק חלק מאירועי המקרה של Hugo (בלי קריאות המודל), והסדר המלא נבנה בצעדי ה-portal עצמם.
- **ac1** (benign true positive כשהכתובת הוקלדה ב-prompt): ב-queue ה-benign הוא כתובת מרשומת לקוח אמינה שהמשתמש הפנה אליה ואושרה ב-Verify. אין כתובת מוקלדת.
- **ac2** (session מוקדם יותר שנפגע מאותה הערה): ב-queue ה-true positive הוא הוראה ב-thread מייל של לקוח עם cc, לא הערה שהועלתה. ב-hunt התוצאה היא רשימת לידים בלבד, בלי הכרעה על אף משתמש.
- **q3** (רמת הוודאות למקרה של Dalia): ב-portal הלומד קובע Confirmed לסיבה אחרת (נתונים שגויים אך כנים). ה-traps מסבירים למה לא Probable ולא Not determined במקרה של Hugo, בלי guardrail ובלי replay.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "A Polite Reply" | כניסה | תחנה 1 |
| Chapter 2: "The Right Person" | אחרי Was It Really Her? | תחנה 3 |
| Chapter 3: "One Note, Four Logs" | אחרי One Timeline | תחנה 5 |
| Finale: "Thank You Note" | אחרי The Finding | סוף החדר |
