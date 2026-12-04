# תסריט חדר 114: Anomalous Use of Enterprise AI Systems

**שם המבצע:** Operation Late Hours
**רמה:** בינוני (ה-primers פתוחים)
**העולם:** Calder & Rowe (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות): משרד עורכי דין של כ-300 איש, שכל עורך דין ופרליגל בו עובד עם עוזר ה-AI הארגוני, ופיד הביקורת שלו (Compliance API Activity Feed) זורם ל-SIEM. המעבדות משתמשות באותו עולם אבל בחשבונות, בתאריכים ובערכים אחרים מהמשימות הנבחנות. Imogen Hartley ו-Tobias Rennick שייכים למשימות הנבחנות ולא מופיעים באף מעבדה.
**המנטור:** Gwendolen Tregarthen, Security Operations Lead במשרד. הקריאות לא נותנות שם לדמות מובילה, ולכן הדמות נוצרה בתוך המשרד, והשם הפרטי ושם המשפחה לא קיימים בשום חדר אחר. (בטקסטים במעבדות אין לשון זכר או נקבה.)

## סיפור הרקע
כללי הנפח של המשרד יורים בכל פעם שמישהו עובד קשה מהרגיל. רוב ההתראות הן דדליין, אפליקציה בטלפון או מחשב נייד חדש. יום שלישי אחד בנובמבר מתחיל בהתראה לפני שהמשרד נפתח, ממשיך באחר צהריים עמוס, ונגמר בסשן שנפתח הרבה אחרי שכולם הלכו הביתה. Gwendolen צריכה אנליסט שיודע להבדיל בין יום חריג לבין פולש, ולהסביר למה.

## המכניקה הייחודית של החדר
**חריג זה לא זדוני.** כל מעבדה שואלת אם המספר החריג שייך לאדם, לקבוצת עמיתים, לאפליקציה או לפולש.
- **Person or App?:** `rush` שבו הלומד ממיין רשומות לכאלה שאדם גרם להן ישירות ולכאלה שאפליקציה כתבה בעצמה.
- **Six Accounts, One Intruder:** `deduce` שבו הלומד מוחק חשבונות עם חריגה תמימה עד שנשאר רק החשבון שחריג בכל השאלות בבת אחת, ושההסבר התמים שלו קרס בבדיקה טלפונית.
- **The Administrator at One in the Morning:** `duel` שבו לכל צעד נדיר וחזק של אדמין עונים בבדיקה שחושפת אותו: רשימה קצרה, כרטיס שינוי, בעלים או מעקב אחרי הגדרה.

תמהיל המשחקים: deduce + duel + rush (ייחודי), ובנוסף worksheet, queue, sort, reader, trace ו-match.

## העולם התלת-ממדי
קמפוס (`campus`) בלילה, עם ארבעה בניינים לפי התחנות, משמאל לימין. theme: `latehours`, scene: `facilitylatehours`, layout: `facility`.

## סדר המשימות
r1, q1 | ac1, f1, ac2, m1 | r2, la1 | ac3, q2, r3, q3, o1

הסדר המקורי של החדר נשמר. שתי ההחלטות הראשונות מגיעות מיד אחרי הקריאה הראשונה, ולכן משמרת היום היא תחנה בפני עצמה. תחנת הבוס נפתחת בסשן הלילה וממשיכה לאירועים הנדירים ולסדר העבודה, כמו בקריאות.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | Normal First | r1, q1 | **Person or App?** (rush) |
| 2 | The Day Shift | ac1, f1, ac2, m1 | **Three Alerts, Three Verdicts** (queue, לפני ac1), **Median, Ratio, Verdict** (worksheet, לפני f1), **Which Question Does It Answer?** (sort, לפני m1) |
| 3 | Who Signed In | r2, la1 | **Read the Sign-in Rows** (reader), **From Sign-in to Session to Network** (trace) |
| 4 (בוס) | Late Hours | ac3, q2, r3, q3, o1 | **Six Accounts, One Intruder** (deduce, הסימן המכריע של ac3), **The Administrator at One in the Morning** (duel), **Take a Rule Apart** (match) |

**הפרדה מהשאלות הנבחנות:**
- **q1** (איזה סוג אירוע הכלל צריך לספור): **Person or App?** מלמד את ההבחנה בין רשומה שאדם גורם לה לבין רשומה שאפליקציה כותבת, על סוגי project, file ו-artifact, על שורות Entra ועל Exchange. שונה: claude_chat_created, claude_chat_viewed, sso_login_initiated ו-compliance_api_accessed לא מופיעים בשום כרטיס.
- **ac1** (false positive: הכלל ספר רשומות viewed): **Three Alerts, Three Verdicts** מלמד את שלושת הפסקים. שונה: ה-misfire הוא עדכון גרסת דפדפן שכלל "client חדש" קרא כמכשיר חדש, ולא רשומות viewed שנספרו.
- **f1** (חישוב היחס 4.5): **Median, Ratio, Verdict** מלמד חציון ויחס על העלאות של פרליגל מ-Employment באוקטובר. שונה: עמודה אחרת, חודש אחר, היחס יוצא 3.5 והכלל לא יורה.
- **ac2** (benign true positive עם אישור של שותף בטלפון): ב-**Three Alerts, Three Verdicts** ה-benign הוא טעינת precedents מאושרת בכרטיס שינוי CHG-2291, דרך Verify with IT, בלי שותף ובלי דדליין של עסקה.
- **m1** (התאמת תצפית לשאלה): **Which Question Does It Answer?** ממיין תצפיות אחרות (user_agent, מדינה, יום חג, העלאות, שיתוף פרויקט, claude_file_id, השקת פיצ'ר) לארבע השאלות ול"סיבה משותפת". שונה: אף אחד מהפריטים של m1 לא מופיע.
- **la1** (האם ההתחברות הצליחה, מה המשמעות של unfamiliarFeatures, אילו שדות מראים שזה לא המחשב של המשרד): **Read the Sign-in Rows** מלמד את אותם שדות על חשבון אחר. שונה: הערכים הפוכים, שני ניסיונות שנכשלו עם 50126 ו-anonymizedIPAddress, ומחשב מנוהל עם device ID. unfamiliarFeatures מופיע בשורה של התחברות מהבית עם ספק אינטרנט חדש, והמשמעות שלו כתובה בהערה לשורה, בלי שאלה עליו. המקור הוא SigninLogs + AADNonInteractiveUserSignInLogs.
- **ac3** (true positive: דפוס מנוע החיפוש): **Six Accounts, One Intruder** מלמד את הסימן המכריע, הרבה חריגות בבת אחת והסבר תמים שקרס, על שישה חשבונות אחרים. שונה בצורה: שעה חריגה, Mac פרטי, קבצים שהגישה אליהם נדחתה, וטענת נסיעה ב-auto-reply שהמנהל הישיר סותר. אין פרויקטים מקבוצות אחרות, אין מחיקות ואין טלפון ל-HR. ההסבר התמים של Corin מאושר על ידי practice manager ולא על ידי בעל החשבון.
- **q2** (מה לבדוק קודם על כתובת חדשה): **From Sign-in to Session to Network** מחבר סשן אחד בשלושה מקורות, והשלב האחרון נוחת על קו המשרד בלידס (198.51.100.52), לא על VPN. אין ברשימת הטווחים טווח VPN, והכתובת של q2 לא מופיעה.
- **q3** (מפתח שאינו של ה-collector קורא נתוני compliance): ה-primer של **The Administrator at One in the Morning** מלמד לקרוא את actor.type ו-actor.api_key_id. שונה: אף צעד בדו-קרב הוא לא compliance_api_accessed.
- **o1** (סדר ששת השלבים): אין מעבדה ששואלת את הסדר. כרטיס ה-runbook של המשרד מופיע כנתון מתויג ב-fieldNote של **Three Alerts, Three Verdicts**, ו-**Take a Rule Apart** מפרק כלל העלאות לחלקיו.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "Ordinary Days" | כניסה | תחנה 1 |
| Chapter 2: "The Day Shift" | אחרי Normal First | תחנה 2 |
| Chapter 3: "After Six" | אחרי Who Signed In | תחנה 4 |
| Finale: "Late Hours" | אחרי Late Hours | סוף החדר |
