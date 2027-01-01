// Qt controls with readable, unreadable, plural, Qt 4, QObject::tr, QMetaObject::tr, Qt 6 view, mutated, menu, tooltip, title, and dialog texts.
// Built as:
//   zig c++ -target x86_64-windows-msvc -O2 -fno-exceptions -fno-rtti -c tests/programs/qt_labels.cpp -o a.obj (+ Qt6Core/Qt6Widgets import libs via llvm-dlltool, linked with lld-link /dll /noentry /nodefaultlib) -> tests/bin/qt-labels.x86_64-windows-msvc.dll
//   zig c++ -target x86_64-linux-gnu -O2 -fno-exceptions -fno-rtti -fPIC -shared -nostdlib -s -Wl,-z,undefs tests/programs/qt_labels.cpp -o tests/bin/qt-labels.x86_64-linux-gnu
//   zig c++ -target arm-linux-gnueabihf -O2 -fno-exceptions -fno-rtti -fPIC -shared -nostdlib -s -Wl,-z,undefs tests/programs/qt_labels.cpp -o tests/bin/qt-labels.arm-linux-gnueabihf

typedef long long qsizetype;
class QByteArrayView { public: qsizetype m_size; const char *m_data; };
class QLatin1StringView { public: qsizetype m_size; const char *m_data; };
class QLatin1String { public: qsizetype m_size; const char *m_data; };
class QString {
    void *d; const void *p; qsizetype n;
public:
    QString(); QString(const QString &); QString(QLatin1StringView); QString(QLatin1String); ~QString();
    QString &operator=(const QString &); QString &operator=(QLatin1String);
    static QString fromUtf8(const char *, long long = -1);
    static QString fromUtf8(QByteArrayView);
    static QString fromLatin1(QByteArrayView);
    static QString fromLocal8Bit(QByteArrayView);
    QString toUpper() const;
    QString &append(const QString &);
    bool startsWith(const char *) const;
};
class QKeySequence { void *d; public: QKeySequence(int); QKeySequence(const QString &); ~QKeySequence(); };
class QObject { void *p[2]; public: static QString tr(const char *s, const char *c = 0, int n = -1); };
class QMetaObject { void *p[4]; public: QString tr(const char *s, const char *c = 0, int n = -1) const; };
class QCoreApplication {
public:
    enum Encoding { CodecForTr, UnicodeUTF8 };
    static QString translate(const char *context, const char *text, const char *hint = 0, int n = -1);
    static QString translate(const char *context, const char *text, const char *hint, Encoding enc, int n);
};
class QAction { void *p[4]; public: void setShortcut(const QKeySequence &); };
class QMenu { void *p[6]; public: QAction *addAction(const QString &); QAction *addAction(const QString &, const QKeySequence &); };
class QMenuBar { void *p[6]; public: QMenu *addMenu(const QString &); };
class QWidget : public QObject { void *p[6]; public: explicit QWidget(QWidget *parent = 0, int flags = 0); void setWindowTitle(const QString &); void setToolTip(const QString &); };
class QMainWindow : public QWidget { public: QMenuBar *menuBar() const; };
class QAbstractButton : public QWidget { public: void setText(const QString &); };
class QPushButton : public QAbstractButton { public: explicit QPushButton(QWidget *parent = 0); explicit QPushButton(const QString &, QWidget *parent = 0); };
class QMessageBox { public: static int warning(QWidget *parent, const QString &title, const QString &text, int buttons = 0x400); };
class QFileDialog { public: static QString getOpenFileName(QWidget *parent, const QString &caption, const QString &dir, const QString &filter); };

struct Ui { QPushButton *a4, *ok, *user; };
struct Pair { QPushButton *first, *second; };
extern void sink(const QString &);
char writable_text[] = "Mutable";
static QByteArrayView bav(const char *s, qsizetype n) { QByteArrayView r = { n, s }; return r; }
static QLatin1StringView lsv(const char *s, qsizetype n) { QLatin1StringView r = { n, s }; return r; }
static QLatin1String ls(const char *s, qsizetype n) { QLatin1String r = { n, s }; return r; }

void setupUi(Ui *u, QWidget *w) {
    u->a4 = new QPushButton(w); u->ok = new QPushButton(w); u->user = new QPushButton(w);
    w->setWindowTitle(QCoreApplication::translate("SheetSizes", "Sheet sizes"));
    u->a4->setText(QCoreApplication::translate("SheetSizes", "A4"));
    u->ok->setText(QCoreApplication::translate("SheetSizes", "OK"));
    u->user->setText(QCoreApplication::translate("SheetSizes", "User"));
}

void var_with_disambig(Pair *u, QWidget *w, const char *dyn) {
    u->first = new QPushButton(w); u->second = new QPushButton(w);
    u->first->setText(QCoreApplication::translate("MyDialog", dyn, "button label"));
    u->second->setText(QCoreApplication::translate("MyDialog", "Apply", "verb"));
}

void first_unreadable(Pair *u, QWidget *w) {
    u->first = new QPushButton(w); u->second = new QPushButton(w);
    u->first->setText(QCoreApplication::translate("MyDialog", writable_text));
    u->second->setText(QCoreApplication::translate("MyDialog", "Close"));
}

void second_unreadable(Pair *u, QWidget *w, const char *dyn) {
    u->first = new QPushButton(w); u->second = new QPushButton(w);
    u->first->setText(QCoreApplication::translate("MyDialog", "First"));
    u->second->setText(QCoreApplication::translate("MyDialog", dyn));
}

void unused_and_live(Pair *u, QWidget *w, const char *dyn) {
    u->first = new QPushButton(w); u->second = new QPushButton(w);
    sink(QCoreApplication::translate("MyDialog", "Stale"));
    QString a = QCoreApplication::translate("MyDialog", dyn);
    QString b = QCoreApplication::translate("MyDialog", "Fresh");
    u->first->setText(a); u->second->setText(b);
}

class MyWidget : public QWidget {
public:
    void build_tr(Pair *u, const char *dyn);
    void build_meta_tr(Pair *u, const QMetaObject *mo, const char *dyn);
};
void MyWidget::build_tr(Pair *u, const char *dyn) {
    u->first = new QPushButton(this); u->second = new QPushButton(this);
    u->first->setText(tr("Save", "verb")); u->second->setText(tr(dyn, "verb"));
}
void MyWidget::build_meta_tr(Pair *u, const QMetaObject *mo, const char *dyn) {
    u->first = new QPushButton(this); u->second = new QPushButton(this);
    u->first->setText(mo->tr("Save", "verb")); u->second->setText(mo->tr(dyn, "verb"));
}

void plural_and_qt4(Pair *u, QWidget *w, int n, const char *dyn) {
    u->first = new QPushButton(w); u->second = new QPushButton(w);
    u->first->setText(QCoreApplication::translate("Ctx", "%n file(s)", 0, n));
    u->second->setText(QCoreApplication::translate("Ctx", dyn, "qt4_disambig", QCoreApplication::UnicodeUTF8, n));
}

void menu_tip_title(QMainWindow *win, const char *dyn, int key) {
    win->setWindowTitle(QCoreApplication::translate("MainWin", dyn, "title hint"));
    QPushButton *b = new QPushButton(win);
    b->setText(QCoreApplication::translate("MainWin", "Run"));
    b->setToolTip(QCoreApplication::translate("MainWin", dyn, "tip hint"));
    QMenu *m = win->menuBar()->addMenu(QCoreApplication::translate("MainWin", dyn, "menu hint"));
    m->addAction(QCoreApplication::translate("MainWin", "Open"))->setShortcut(QKeySequence(key));
    m->addAction(QCoreApplication::translate("MainWin", dyn, "action hint"), QKeySequence(QString::fromUtf8("Ctrl+S")));
}

void dialogs_and_query(QWidget *w, const char *dyn) {
    QFileDialog::getOpenFileName(w, QCoreApplication::translate("Dlg", dyn), QString::fromUtf8("/tmp"), QString::fromUtf8("*.txt"));
    QFileDialog::getOpenFileName(w, QCoreApplication::translate("Dlg", "Pick file"), QString::fromUtf8("/tmp"), QString::fromUtf8("*.txt"));
    QMessageBox::warning(w, QCoreApplication::translate("Dlg", dyn), QCoreApplication::translate("Dlg", "Disk full"));
    QPushButton *b = new QPushButton(w);
    QString s = QCoreApplication::translate("Dlg", dyn);
    if (s.startsWith("http")) sink(s);
    b->setText(s);
}

void views_and_assign(QPushButton **a, QWidget *w) {
    w->setWindowTitle(QString::fromUtf8(bav("View title", 10)));
    a[0] = new QPushButton(QString::fromUtf8(bav("FromView", 8)), w);
    a[0]->setToolTip(QString::fromUtf8(bav("Tip", 3)));
    a[1] = new QPushButton(QString::fromLatin1(bav("Latin", 5)), w);
    a[2] = new QPushButton(QString(lsv("Latin view", 10)), w);
    a[3] = new QPushButton(QString(ls("Latin string", 12)), w);
    a[4] = new QPushButton(QString::fromLocal8Bit(bav("Local", 5)), w);
    QString s = QCoreApplication::translate("Ctx", "One");
    a[5] = new QPushButton(s, w);
    s = ls("Three", 5);
    a[6] = new QPushButton(s, w);
}

void mutated_and_branches(QPushButton **a, QWidget *w, bool on) {
    a[0] = new QPushButton(QCoreApplication::translate("Ctx", "upper").toUpper(), w);
    QString s = QCoreApplication::translate("Ctx", "Base");
    s.append(QCoreApplication::translate("Ctx", "Added"));
    a[1] = new QPushButton(s, w);
    a[2] = new QPushButton(w);
    a[2]->setText(on ? QCoreApplication::translate("Ctx", "Stop") : QCoreApplication::translate("Ctx", "Start"));
}
