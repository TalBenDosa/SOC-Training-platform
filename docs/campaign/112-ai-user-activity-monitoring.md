# תסריט חדר 112: AI User Activity Monitoring

**שם המבצע:** Operation Second Draft
**רמה:** בינוני (ה-primers פתוחים)
**העולם:** Harbourline Insurance (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות): מחלקת התביעות עובדת עם Microsoft 365 Copilot, ועורכי הדין של ה-subrogation עובדים ב-Claude Enterprise. המעבדות משתמשות באותו עולם אבל באנשים, תביעות, קבצים, תאריכים וערכים אחרים מהמשימות הנבחנות (Jude Farrant, Owen Halloway, Hanne Ostrom, Mia Seddon, Felix Dorran, Rowan Kerrigan, Callie Northam; תביעות HL-50977, HL-50431, HL-50812, HL-51120).
**המנטור:** Dana Whitlock, SOC Lead (הדמות מהקריאות). (בטקסטים במעבדות אין לשון זכר או נקבה.)

## סיפור הרקע
מכתב פשרה לתביעה HL-50977 יצא בטיוטה השנייה שלו עם אבחנה רפואית של תובע אחר. Owen Halloway כתב את שתי הטיוטות עם Copilot ב-Word. לכל prompt נשארה רשומת audit, ואף רשומה לא מכילה מילה ממה שהוקלד. התפקיד של Dana הוא למצוא אנליסט שיודע להגיד מה הרשומות מוכיחות ומה הן לעולם לא יוכיחו. בסוף השרשרת מתברר שקובץ רפואי של HL-50431 הועלה בטעות על ידי שירות הסריקה לתיקייה של HL-50977, ו-Copilot פשוט קרא אותו.

## המכניקה הייחודית של החדר
- **First Draft, Second Draft:** `spotdiff` ששם זו לצד זו שתי רשומות CopilotInteraction של אותו אדם (טיוטה ראשונה ושנייה). הלומד מוצא את ההבדלים שמשנים את מה שהרשומה מוכיחה (משאב חדש ב-AccessedResources, נתיב התיקייה, ClientIP), ומבדיל אותם מהבדלים שיש בכל רשומה חדשה (Id, זמן, מזהי הודעות, ThreadId חדש).
- **Which Account Is It?:** `deduce` שמייחס פעילות של Claude Enterprise לחשבון לפי שדות ה-actor, עד ל-user_id היציב.
- **Count Chats, Not Loads:** `tune` של כלל גישה המונית, שבו מונה גולמי של claude_chat_viewed מפיל את הכלל על טאב שמתרענן, ורק מספר הצ'אטים השונים מפריד.

תמהיל המשחקים: deduce + spotdiff + tune (ייחודי), ובנוסף reader x2, anatomy, queue, trace, sort ו-worksheet.

## העולם התלת-ממדי
קמפוס (`campus`) עם חמישה מבנים לפי התחנות. theme: `seconddraft`, scene: `facilityseconddraft`, layout: `facility`.

## סדר המשימות
r1, q1, la1 | r2, la2, m1, q2 | ac1 | r3, o1, q3 | f1, q4

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | The Slip | r1, q1, la1 | **Read a Copilot Record from Outlook** (reader), **First Draft, Second Draft** (spotdiff, תרגול לפני la1) |
| 2 | The Second Vendor | r2, la2, m1, q2 | **One Claude Activity, Field by Field** (anatomy), **Count Chats, Not Loads** (tune), **The Feed Watching Itself** (reader), **Which Account Is It?** (deduce, תרגול לפני la2) |
| 3 | The Night Key | ac1 | **The Labelled-File Rule, Three Alerts** (queue, תרגול לפני ההחלטה) |
| 4 | The Chain | r3, o1, q3 | **From Record to File to Sign-in** (trace), **What the Trail Lets You Say** (sort) |
| 5 (בוס) | Second Draft | f1, q4 | **Group the Morning by Thread** (worksheet, תרגול לפני f1) |

**הפרדה מהשאלות הנבחנות:**
- **q1** (מה לתקן בהערת המסירה: הרשומה מציגה מה Copilot קרא ולא את ה-prompt): ה-primer של **Read a Copilot Record from Outlook** מלמד שהרשומה מכילה מזהי הודעות ולא מילים, ו-i2 ב-**What the Trail Lets You Say** מתרגל את זה על Owen. שונה: אדם אחר, ואין שאלה על הערת מסירה.
- **la1** (ThreadId לשיחה, מה הרשומה מוכיחה על קובץ עם תווית, ClientIP כ-lead): **Read a Copilot Record from Outlook** מלמד את השדות על Jude ב-Outlook ב-4 בנובמבר, ושואל AppHost, Contexts, UserType ו-Status failure. **First Draft, Second Draft** מלמד תווית רגישות ו-ClientIP כ-lead על שתי רשומות של Owen. שונה: אף מעבדה לא שואלת איזה ערך מחפשים כדי למצוא את שאר השיחה, ומזהה התווית שונה.
- **la2** (user_id כמפתח אחרי שינוי מייל, ושם הקובץ דרך claude_file_id): **Which Account Is It?** מלמד את user_id על Hanne, שהכתובת שלה השתנתה בגלל תקן שמות ב-1 בספטמבר. **The Feed Watching Itself** מלמד שאין שם קובץ בפעילות ושמחפשים לפי claude_file_id (העלאה של Mia, מזהה קובץ אחר). שונה: אדם אחר, סיבה אחרת לשינוי, ואין שאלה על איזה שדה לחפש היסטוריה. הערות ה-anatomy על שדות אחרים ניטרליות ולא פוסלות מסיחים.
- **m1** (התאמת שדה לשאלה): כל ששת השדות מופיעים כנתונים עם הסבר ב-anatomy, ב-reader וב-deduce, ואף מעבדה לא שואלת את ההתאמה.
- **q2** (11 טעינות של צ'אט אחד): **Count Chats, Not Loads** מלמד שטעינות לא מאוחדות ושהן טעינה של אפליקציה. שונה: כלל לפי שעת משתמש ומספר צ'אטים שונים, בלי שאלה על ניסוח נכון. ב-sort אין פריט על viewed.
- **ac1** (פעילות compliance_api_accessed של מפתח ה-collector בלילה: benign true positive): **The Labelled-File Rule, Three Alerts** מלמד את שלוש התוויות על כלל אחר לגמרי (Copilot, קובץ עם תווית מכתובת חיצונית): נסיעה מאושרת, misfire על Status failure וחשבון בחופשה. שונה: מוצר אחר, כלל אחר. כלל 4 (זרם compliance_api_accessed של ה-collector מול רשימת הנכסים) נלמד ב-**The Feed Watching Itself** על 20 באוקטובר, לפני החלפת המפתח: מפתח אחר וכתובת אחרת (מרכז הנתונים הישן), ולא הערכים של ac1.
- **o1** (סדר השרשרת): **From Record to File to Sign-in** מתרגל את המעברים (רשומה, SharePoint FileAccessed, sign-in). שלבים 1, 2 ו-6 מוצגים כנתונים מתויגים ב-lead וב-fieldNote. הסדר עצמו לא נשאל, ואין מעבדה מסוג sequence.
- **q3** (חיפוש ריק 20 דקות אחרי שימוש): ה-primer של **What the Trail Lets You Say** מציג את העיכוב כנתון בלבד. הפריטים של ה-sort בודקים מגבלות אחרות (פיצ'ר שהופעל מאוחר, retention, שם קובץ חסר, ClientIP), ואף פריט לא שואל על עיכוב.
- **f1** (איזה קובץ נוסף נקרא באותה שיחה): **Group the Morning by Thread** מלמד קיבוץ לפי ThreadId על הבוקר של Jude ב-12 בנובמבר, ושואל ספירות (כמה שיחות, כמה קבצים בשיחה, כמה רשומות בלי קבצים). שונה: אדם, קבצים ושאלות אחרים, ואין שאלה על שם הקובץ הנוסף.
- **q4** (מאיפה מגיע הנוסח: eDiscovery דרך הצוות של compliance): המעבדות אומרות רק שהמילים נמצאות מחוץ לרשומת ה-audit, בשכבת התוכן. המקור עצמו לא מוזכר ולא נשאל.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "The Slip" | כניסה | תחנה 1 |
| Chapter 2: "Another Assistant" | אחרי The Second Vendor | תחנה 3 |
| Chapter 3: "The Wrong Folder" | אחרי The Chain | תחנה 5 |
| Finale: "Second Draft" | אחרי Second Draft | סוף החדר |
