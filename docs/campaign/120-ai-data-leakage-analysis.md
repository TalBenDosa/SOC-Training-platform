# תסריט חדר 120: Analyzing AI Data Leakage Events

**שם המבצע:** Operation Copy Shop
**רמה:** בינוני (ה-primers פתוחים)
**העולם:** Tessaly Pharma (החברה של החדר עצמו, כמו בקריאות ובמשימות הנבחנות): חברת תרופות שצוות המחקר שלה נמצא ימים ספורים לפני הגשה של ניסוי TX-204. ה-assistant המאושר הוא Microsoft 365 Copilot, ואין לחברה הסכם עם אף ספק AI אחר. המעבדות משתמשות באותו עולם אבל במשתמשים, אתרים, תאריכים וערכים אחרים מהמשימות הנבחנות.
**המנטור:** Marit Kovalenko, SOC Shift Lead ב-Tessaly (בקריאות אין דמות מובילה, לכן הומצאה דמות אחת בתוך החברה; השם הפרטי ושם המשפחה לא בשימוש בשום חדר אחר). (בטקסטים במעבדות אין לשון זכר או נקבה.)

## סיפור הרקע
אתר AI הוא מכון צילום ציבורי: העבודה חוזרת מיד, ואף אחד לא יכול לבדוק מה המכונה שמרה. במשמרת הערב התראות ה-DLP מתחילות להיערם: הדבקה, העלאה של קובץ, ומספרי כרטיסי אשראי שנשלחו לאתר בלי חוזה. Marit צריכה אנליסט שיודע לומר מה באמת יצא, מה נתפס ומה חמק.

## המכניקה הייחודית של החדר
- **The Route Out:** `pathway` שבו הלומד מוביל קובץ מלפטופ מנוהל ב-Chrome החוצה, שומר אחרי שומר: Endpoint DLP, ה-gateway, מילוני ה-DLP, ועד אתר ה-AI. מסיחים: Browser DLP (רק ב-Edge for Business), ה-SIEM (לא על הקו), ו-Copilot (היעד המאושר).
- **At the Exit:** `intercept` שבו טרנזקציות של ה-gateway לאתרי AI נוחתות, והלומד חוסם את מה שנושא תוכן רגיש לאתר מחוץ לשליטת Tessaly ומעביר קריאות דף, בקשות בלי התאמה ושימוש ב-tenant המאושר.
- **Can It Come Back?:** `rush` על מה שאפשר להחזיר ברוטציה (מפתחות, סיסמאות, טוקנים) ומה שלא (מידע על אנשים, תוצאות, סודות מסחריים).

תמהיל המשחקים: intercept + pathway + rush (ייחודי), ובנוסף sort x2, reader x2, queue ו-worksheet.

## העולם התלת-ממדי
קמפוס (`campus`) עם חמישה מבנים לפי התחנות, משמאל לימין. theme: `copyshop`, scene: `facilitycopyshop`, layout: `facility`.

## סדר המשימות
r1, q1, la1 | ac1 | r2, q2, la2 | ac2, m1 | r3, q3, o1, f1

הסדר המקורי של החדר נשמר.

## התחנות
| # | תחנה | משימות | המעבדות |
|---|---|---|---|
| 1 | The Paste | r1, q1, la1 | **Which Way Out?** (sort), **Read One DLP Match** (reader) |
| 2 | The Upload | ac1 | **Four Matches, Three Verdicts** (queue, תרגול לפני ההחלטה) |
| 3 | Three Guards | r2, q2, la2 | **The Route Out** (pathway), **At the Exit** (intercept), **Read One Gateway Row** (reader) |
| 4 | Test Data | ac2, m1 | **Live or Sample?** (sort, תרגול לפני ההחלטה) |
| 5 (בוס) | Line Four | r3, q3, o1, f1 | **Count What Really Left** (worksheet), **Can It Come Back?** (rush) |

**הפרדה מהשאלות הנבחנות:**
- **q1** (Copilot שמציג תוצאות לא מוסתרות לסטטיסטיקאית: איזה נתיב דליפה): **Which Way Out?** מלמד את ארבעת הנתיבים על שמונה מקרים אחרים. שונה: המקרה של assistant output הוא צ'טבוט תמיכה ציבורי שמקריא תביעה של מטופל אחר, לא Copilot ולא מסמך מחקר.
- **la1** (EnforcementMode 3, Count מול UniqueCount, איפה מופיע היעד): **Read One DLP Match** קורא רשומה של פקיד כספים שהדביק IBAN ב-12 בנובמבר, עם EnforcementMode 4. שונה: סוג מידע אחר, מצב אכיפה אחר, ואין שאלה על היעד. רשימת המצבים מופיעה ב-primer כנתון עם תוויות, בלי הכלל בניסוח הנבחן; ההבדל בין Count ל-UniqueCount מוצג בדוגמה של מספרי טלפון.
- **ac1** (העלאת workbook עם Justification מלא לאתר בלי הסכם: true positive): **Four Matches, Three Verdicts** מלמד את שלוש התוויות. שונה: ה-true positive הוא הדבקה של מסלול סינתזה לאתר תרגום תחת כלל במצב audit (בלי אזהרה ובלי Justification), ושאר ההתראות הן Copilot תחת תוכנית מאושרת, תגי נכסים של מקררים, וקובץ שכר יועצים שהועלה לאתר מצגות AI עם הנימוק המובנה "established business workflow", שבעל התהליך מפריך ב-Verify (כך מתורגל שה-Justification הוא טענה ולא אישור).
- **q2** (לפטופ קבלן לא מנוהל, ssldecrypted No): אף מעבדה לא מציגה session לא מפוענח. **The Route Out** מראה רק שה-gateway פותח את ה-session ומריץ מילונים לפני שהמדיניות פועלת, ו-**Read One Gateway Row** מציג את ssldecrypted כשדה עם תווית.
- **la2** (bytes שהועלו, ומה שדה user אומר על החשבון): **Read One Gateway Row** קורא שורה של Regulatory Affairs ל-aiscribe.example ב-19 בנובמבר ושואל על method, אתר, פענוח, action ושל מי ה-session שעבר ב-gateway (שדה user, עם הסבר שהוא לא החשבון באתר). שונה: לא שואל על bytes; requestsize מופיע רק כהערה עם תווית.
- **ac2** (מספרי כרטיס בדיקה בקבצי fixture: false positive): **Live or Sample?** ממיין סימנים בתוכן: מספר אתר שחוזר, תאריך לידה 1970, מינון PLACEHOLDER, מול פרטים משתנים ומזהים שמופיעים בדוח ניטור. שונה: אין שמות קבצים, אין מספרי כרטיס, אין שמות Test User ואין הצהרה של בעל המידע.
- **m1** (התאמת מקור לשאלה): אף מעבדה לא שואלת את ההתאמה. המקורות מופיעים כנתונים: רשומת endpoint ב-reader הראשון, שורת gateway ב-reader השני וב-intercept, העתק הראיה ב-queue וב-worksheet.
- **q3** (מחיקה ע"י המשתמשת, לא ניתנת לאימות, אין רוטציה): **Can It Come Back?** מלמד רוטציה מול מה שאי אפשר להנפיק מחדש. שונה: אין כרטיס על מחיקת שיחה, וה-primer לא מזכיר מחיקה.
- **o1** (סדר דף ה-scoping): אין מעבדה ששואלת את הסדר. ה-primer של **Count What Really Left** מציג דף סגור של חברה אחרת, שש שורות, כנתון.
- **f1** (כמה מזהי נבדקים הגיעו לחשבון האישי): **Count What Really Left** מלמד את האות המכריע על session אחר: ייצוא של ה-web gateway (לא Activity explorer) של L. Varnholt מ-HR, מזהי עובדים ל-quillpad.example ב-24 בנובמבר. שונה: עמודות אחרות, אין עמודת "חדשים", הלומד מוריד בעצמו את 22 המזהים שחזרו בקובץ, וההסחות הן קריאת דף ב-GET, שורה של משתמש אחר, העלאה ל-SharePoint הפנימי ובקשה שנחסמה ב-gateway.

## סרטונים (כל אחד מסתיים בכרטיס NEXT MISSION עם הפעולה הראשונה, ולא חושף את תשובות התרגול שאחריו)
| סרטון | מתי | הפניה |
|---|---|---|
| Intro: "The Copy Shop" | כניסה | תחנה 1 |
| Chapter 2: "Three Guards" | אחרי The Upload | תחנה 3 |
| Chapter 3: "Numbers That Belong to Nobody" | אחרי Test Data | תחנה 5 |
| Finale: "Line Four" | אחרי Line Four | סוף החדר |
