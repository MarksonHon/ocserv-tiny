//! Terminal user interface for editing the database and managing sessions.

mod check;
mod form;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Style, Stylize};
use ratatui::text::Line;
use ratatui::widgets::{Block, List, ListState, Paragraph, Tabs, Wrap};

use crate::admin::{self, Reply, Request, SessionInfo};
use crate::db::{Db, NetKind, SETTING_KEYS, User, UserImport, parse_yes_no, yes_no};
use crate::password;
use form::{Field, Form, Outcome};

const TABS: [&str; 6] = ["Server", "Users", "Groups", "Network", "Sessions", "Check"];
const SERVER: usize = 0;
const USERS: usize = 1;
const GROUPS: usize = 2;
const NETWORK: usize = 3;
const SESSIONS: usize = 4;
const CHECK: usize = 5;
const NO_GROUP: &str = "(none)";
const ALL_GROUPS: &str = "(global)";

enum Action {
    Setting(&'static str),
    User(Option<i64>),
    Group(Option<i64>),
    NetEntry,
    Import,
    Export,
}

#[derive(Clone, Copy)]
enum Deletion {
    User(i64),
    Group(i64),
    NetEntry(i64),
    Kick(u64),
}

/// One line of a list and what it refers to.
struct Row {
    text: String,
    id: i64,
}

enum Popup {
    None,
    Form(Box<Form>, Action),
    Confirm(String, Deletion),
    ConfirmImport(PathBuf, UserImport),
}

struct App {
    db: Db,
    path: PathBuf,
    tab: usize,
    rows: Vec<Row>,
    selection: ListState,
    popup: Popup,
    status: String,
    refreshed: Instant,
}

impl App {
    fn new(path: &Path) -> Result<App> {
        let mut app = App {
            db: Db::open(path)?,
            path: path.to_path_buf(),
            tab: SERVER,
            rows: Vec::new(),
            selection: ListState::default(),
            popup: Popup::None,
            status: String::new(),
            refreshed: Instant::now(),
        };
        app.refresh();
        Ok(app)
    }

    fn refresh(&mut self) {
        self.rows = match self.load_rows() {
            Ok(rows) => rows,
            Err(error) => vec![Row {
                text: format!("{error:#}"),
                id: -1,
            }],
        };
        let last = self.rows.len().saturating_sub(1);
        let selected = self.selection.selected().unwrap_or(0).min(last);
        self.selection
            .select((!self.rows.is_empty()).then_some(selected));
        self.refreshed = Instant::now();
    }

    fn group_names(&self) -> Result<Vec<String>> {
        Ok(self.db.groups()?.into_iter().map(|g| g.name).collect())
    }

    fn group_name(&self, id: Option<i64>) -> Result<String> {
        Ok(self
            .db
            .groups()?
            .into_iter()
            .find(|g| Some(g.id) == id)
            .map(|g| g.name)
            .unwrap_or_default())
    }

    fn sessions(&self) -> Result<Vec<SessionInfo>> {
        match admin::request(&self.path, &Request::List)? {
            Reply::Sessions(sessions) => Ok(sessions),
            Reply::Kicked(_) => bail!("unexpected reply"),
        }
    }

    fn load_rows(&self) -> Result<Vec<Row>> {
        let row = |id: i64, text: String| Row { id, text };
        Ok(match self.tab {
            SERVER => {
                let settings = self.db.settings()?;
                SETTING_KEYS
                    .iter()
                    .enumerate()
                    .map(|(i, key)| row(i as i64, format!("{key:24} {}", settings.get(key))))
                    .collect()
            }
            USERS => {
                let mut rows = Vec::new();
                for user in self.db.users()? {
                    rows.push(row(
                        user.id,
                        format!(
                            "{:24} {:8} group {:16} {}",
                            user.username,
                            if user.enabled { "enabled" } else { "disabled" },
                            self.group_name(user.group_id)?,
                            user.static_ipv4.map(|a| a.to_string()).unwrap_or_default()
                        ),
                    ));
                }
                rows
            }
            GROUPS => {
                let users = self.db.users()?;
                self.db
                    .groups()?
                    .into_iter()
                    .map(|g| {
                        let members = users.iter().filter(|u| u.group_id == Some(g.id)).count();
                        row(g.id, format!("{:24} {members} member(s)", g.name))
                    })
                    .collect()
            }
            NETWORK => {
                let mut rows = Vec::new();
                for entry in self.db.net_entries()? {
                    let scope = match entry.group_id {
                        Some(id) => self.group_name(Some(id))?,
                        None => ALL_GROUPS.into(),
                    };
                    rows.push(row(
                        entry.id,
                        format!("{scope:16} {:14} {}", entry.kind.name(), entry.value),
                    ));
                }
                rows
            }
            SESSIONS => self
                .sessions()?
                .into_iter()
                .map(|s| {
                    row(
                        s.id as i64,
                        format!(
                            "{:20} {:12} {:16} from {:40} {:12} {}m",
                            s.username,
                            s.group,
                            s.address,
                            s.peer,
                            if s.connected {
                                "connected"
                            } else {
                                "resumable"
                            },
                            s.age_seconds / 60
                        ),
                    )
                })
                .collect(),
            _ => check::run(&self.db, &self.path)?
                .into_iter()
                .map(|text| row(0, text))
                .collect(),
        })
    }

    fn help(&self) -> &'static str {
        match self.tab {
            SERVER => "Enter edit  i import JSON  x export JSON",
            USERS => "a add  e edit  d delete",
            GROUPS => "a add  e rename  d delete",
            NETWORK => "a add  d delete  (a group's entries replace global ones of the same kind)",
            SESSIONS => "k kick  r refresh",
            _ => "r run again",
        }
    }

    fn user_form(&self, user: Option<&User>) -> Result<Form> {
        let mut groups = vec![NO_GROUP.to_string()];
        groups.extend(self.group_names()?);
        let group = self.group_name(user.and_then(|u| u.group_id))?;
        let title = if user.is_some() {
            "Edit user (empty password keeps the current one)"
        } else {
            "New user"
        };
        Ok(Form::new(
            title,
            vec![
                Field::text("username", user.map_or("", |u| u.username.as_str())),
                Field::password("password"),
                Field::password("password again"),
                Field::choice("group", groups, &group),
                Field::text(
                    "static IPv4 (optional)",
                    user.and_then(|u| u.static_ipv4)
                        .map(|a| a.to_string())
                        .unwrap_or_default(),
                ),
                Field::choice(
                    "enabled",
                    vec!["yes".into(), "no".into()],
                    &yes_no(user.is_none_or(|u| u.enabled)),
                ),
            ],
        ))
    }

    fn open_editor(&mut self, existing: bool) -> Result<()> {
        let id = self
            .selection
            .selected()
            .and_then(|i| self.rows.get(i))
            .map(|r| r.id);
        let id = match (existing, id) {
            (true, Some(id)) => Some(id),
            (true, None) => return Ok(()),
            (false, _) => None,
        };
        let (form, action) = match (self.tab, id) {
            (SERVER, Some(index)) => {
                let key = SETTING_KEYS
                    .get(index as usize)
                    .context("unknown setting")?;
                let value = self.db.settings()?.get(key);
                let form = Form::new("Setting", vec![Field::text(key, value)]);
                (form, Action::Setting(key))
            }
            (USERS, id) => {
                let users = self.db.users()?;
                let user = users.iter().find(|u| Some(u.id) == id);
                (self.user_form(user)?, Action::User(id))
            }
            (GROUPS, id) => {
                let name = self.group_name(id)?;
                let form = Form::new("Group", vec![Field::text("name", name)]);
                (form, Action::Group(id))
            }
            (NETWORK, None) => {
                let mut groups = vec![ALL_GROUPS.to_string()];
                groups.extend(self.group_names()?);
                let kinds = NetKind::ALL.iter().map(|k| k.name().into()).collect();
                let form = Form::new(
                    "New network entry",
                    vec![
                        Field::choice("group", groups, ALL_GROUPS),
                        Field::choice("kind", kinds, NetKind::Include.name()),
                        Field::text("value", ""),
                    ],
                );
                (form, Action::NetEntry)
            }
            _ => return Ok(()),
        };
        self.popup = Popup::Form(Box::new(form), action);
        Ok(())
    }

    fn submit(&self, form: &Form, action: &Action) -> Result<()> {
        let value = |i: usize| form.fields[i].value.as_str();
        match action {
            Action::Setting(key) => {
                let mut settings = self.db.settings()?;
                settings.set(key, value(0))?;
                self.db.save_settings(&settings)?;
            }
            Action::User(id) => {
                let username = value(0).trim();
                ensure!(username.len() <= crate::ipc::MAX_USERNAME, "name too long");
                let secret = value(1);
                ensure!(secret == value(2), "the passwords differ");
                ensure!(
                    secret.len() <= crate::ipc::MAX_PASSWORD,
                    "password too long"
                );
                let existing = self.db.users()?.into_iter().find(|u| Some(u.id) == *id);
                let password_hash = if secret.is_empty() {
                    existing
                        .map(|u| u.password_hash)
                        .context("a password is required")?
                } else {
                    password::hash(secret)?
                };
                let group = match value(3) {
                    NO_GROUP => "",
                    name => name,
                };
                let address = value(4).trim();
                self.db.save_user(&User {
                    id: id.unwrap_or(0),
                    username: username.into(),
                    password_hash,
                    enabled: parse_yes_no(value(5))?,
                    group_id: self.db.group_id(group)?,
                    static_ipv4: (!address.is_empty())
                        .then(|| address.parse())
                        .transpose()
                        .map_err(|_| anyhow!("not an IPv4 address"))?,
                })?;
            }
            Action::Group(id) => self.db.save_group(*id, value(0).trim())?,
            Action::NetEntry => {
                let group = match value(0) {
                    ALL_GROUPS => "",
                    name => name,
                };
                self.db.add_net_entry(
                    self.db.group_id(group)?,
                    NetKind::parse(value(1))?,
                    value(2),
                )?;
            }
            Action::Import => bail!("import requires confirmation"),
            Action::Export => self.db.export_json(Path::new(value(0)))?,
        }
        Ok(())
    }

    fn ask_delete(&mut self, kick: bool) {
        let Some(row) = self.selection.selected().and_then(|i| self.rows.get(i)) else {
            return;
        };
        let target = match (self.tab, kick) {
            (USERS, false) => Deletion::User(row.id),
            (GROUPS, false) => Deletion::Group(row.id),
            (NETWORK, false) => Deletion::NetEntry(row.id),
            (SESSIONS, true) if row.id >= 0 => Deletion::Kick(row.id as u64),
            _ => return,
        };
        let verb = if kick { "Disconnect" } else { "Delete" };
        let name = row.text.split_whitespace().collect::<Vec<_>>().join(" ");
        self.popup = Popup::Confirm(format!("{verb} {name}?  (y/n)"), target);
    }

    fn delete(&self, target: Deletion) -> Result<()> {
        match target {
            Deletion::User(id) => self.db.delete_user(id),
            Deletion::Group(id) => self.db.delete_group(id),
            Deletion::NetEntry(id) => self.db.delete_net_entry(id),
            Deletion::Kick(session) => {
                admin::request(&self.path, &Request::Kick { session }).map(|_| ())
            }
        }
    }

    /// Returns `false` to quit.
    fn handle(&mut self, key: KeyEvent) -> bool {
        match std::mem::replace(&mut self.popup, Popup::None) {
            Popup::Form(mut form, action) => match form.handle(key) {
                Outcome::Cancel => {}
                Outcome::Continue => self.popup = Popup::Form(form, action),
                Outcome::Submit if matches!(action, Action::Import) => {
                    let mode = match form.fields[1].value.as_str() {
                        "replace" => UserImport::Replace,
                        "overwrite" => UserImport::Overwrite,
                        _ => UserImport::Skip,
                    };
                    self.popup = Popup::ConfirmImport(PathBuf::from(&form.fields[0].value), mode);
                }
                Outcome::Submit => match self.submit(&form, &action) {
                    Ok(()) => {
                        self.status = "saved".into();
                        self.refresh();
                    }
                    Err(error) => {
                        form.error = format!("{error:#}");
                        self.popup = Popup::Form(form, action);
                    }
                },
            },
            Popup::Confirm(_, target) => {
                if key.code == KeyCode::Char('y') {
                    self.status = match self.delete(target) {
                        Ok(()) => "done".into(),
                        Err(error) => format!("{error:#}"),
                    };
                    self.refresh();
                }
            }
            Popup::ConfirmImport(path, mode) => {
                if key.code == KeyCode::Char('y') {
                    self.status = match self.db.import_json(&path, mode) {
                        Ok(()) => "imported".into(),
                        Err(error) => format!("{error:#}"),
                    };
                    self.refresh();
                }
            }
            Popup::None => return self.handle_list(key),
        }
        true
    }

    fn handle_list(&mut self, key: KeyEvent) -> bool {
        self.status.clear();
        let result = match key.code {
            KeyCode::Char('q') => return false,
            KeyCode::Char('i') if self.tab == SERVER => {
                self.popup = Popup::Form(
                    Box::new(Form::new(
                        "Import JSON",
                        vec![
                            Field::text("file", ""),
                            Field::choice(
                                "users",
                                vec!["skip".into(), "overwrite".into(), "replace".into()],
                                "skip",
                            ),
                        ],
                    )),
                    Action::Import,
                );
                Ok(())
            }
            KeyCode::Char('x') if self.tab == SERVER => {
                self.popup = Popup::Form(
                    Box::new(Form::new(
                        "Export JSON (contains password hashes)",
                        vec![Field::text("new file", "")],
                    )),
                    Action::Export,
                );
                Ok(())
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return false,
            KeyCode::Tab | KeyCode::Right => {
                self.switch((self.tab + 1) % TABS.len());
                Ok(())
            }
            KeyCode::BackTab | KeyCode::Left => {
                self.switch((self.tab + TABS.len() - 1) % TABS.len());
                Ok(())
            }
            KeyCode::Char(c @ '1'..='6') => {
                self.switch(c as usize - '1' as usize);
                Ok(())
            }
            KeyCode::Down => {
                self.selection.select_next();
                Ok(())
            }
            KeyCode::Up => {
                self.selection.select_previous();
                Ok(())
            }
            KeyCode::Char('a') if matches!(self.tab, USERS | GROUPS | NETWORK) => {
                self.open_editor(false)
            }
            KeyCode::Char('e') | KeyCode::Enter if matches!(self.tab, SERVER | USERS | GROUPS) => {
                self.open_editor(true)
            }
            KeyCode::Char('d') => {
                self.ask_delete(false);
                Ok(())
            }
            KeyCode::Char('k') => {
                self.ask_delete(true);
                Ok(())
            }
            KeyCode::Char('r') => {
                self.refresh();
                Ok(())
            }
            _ => Ok(()),
        };
        if let Err(error) = result {
            self.status = format!("{error:#}");
        }
        true
    }

    fn switch(&mut self, tab: usize) {
        self.tab = tab;
        self.selection = ListState::default();
        self.refresh();
    }

    fn draw(&mut self, frame: &mut Frame) {
        let [tabs, body, status] = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(2),
        ])
        .areas(frame.area());
        let titles = TABS
            .iter()
            .enumerate()
            .map(|(i, t)| format!("{} {t}", i + 1));
        frame.render_widget(
            Tabs::new(titles)
                .select(self.tab)
                .block(Block::bordered().title(" ocserv-tiny ")),
            tabs,
        );
        if self.tab == CHECK {
            // Advice can be longer than the terminal is wide.
            let lines: Vec<Line> = self
                .rows
                .iter()
                .map(|r| Line::from(r.text.as_str()))
                .collect();
            frame.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: false })
                    .block(Block::bordered()),
                body,
            );
        } else {
            let list = List::new(self.rows.iter().map(|r| r.text.as_str()))
                .block(Block::bordered())
                .highlight_style(Style::new().reversed());
            frame.render_stateful_widget(list, body, &mut self.selection);
        }
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(format!("{}  |  Tab/1-6 switch  q quit", self.help()).dim()),
                Line::from(self.status.as_str().yellow()),
            ]),
            status,
        );
        match &self.popup {
            Popup::None => {}
            Popup::Form(form, _) => form.draw(frame),
            Popup::Confirm(question, _) => {
                Form::draw_question(frame, question);
            }
            Popup::ConfirmImport(_, mode) => {
                Form::draw_question(
                    frame,
                    &format!(
                        "Import configuration and {mode:?} users? Existing configuration will change. (y/n)"
                    ),
                );
            }
        }
    }
}

pub fn run(path: &Path) -> Result<()> {
    let mut app = App::new(path)?;
    let mut terminal = ratatui::try_init()?;
    let result = loop {
        if let Err(error) = terminal.draw(|frame| app.draw(frame)) {
            break Err(error.into());
        }
        match event::poll(Duration::from_millis(500)) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => {
                    if !app.handle(key) {
                        break Ok(());
                    }
                }
                Ok(_) => {}
                Err(error) => break Err(error.into()),
            },
            Ok(false) => {
                if app.tab == SESSIONS && app.refreshed.elapsed() > Duration::from_secs(2) {
                    app.refresh();
                }
            }
            Err(error) => break Err(error.into()),
        }
    };
    ratatui::restore();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(app: &mut App, code: KeyCode) {
        assert!(app.handle(KeyEvent::new(code, KeyModifiers::NONE)));
    }

    #[test]
    fn json_forms_export_and_confirm_import() {
        let mut random = [0; 8];
        getrandom::fill(&mut random).unwrap();
        let dir = std::env::temp_dir().join(format!("ocst-tui-{}", u64::from_ne_bytes(random)));
        std::fs::create_dir(&dir).unwrap();
        let mut app = App::new(&dir.join("server.db")).unwrap();
        let backup = dir.join("backup.json");
        key(&mut app, KeyCode::Char('x'));
        for c in backup.to_str().unwrap().chars() {
            key(&mut app, KeyCode::Char(c));
        }
        key(&mut app, KeyCode::Enter);
        assert!(backup.exists());

        let mut settings = app.db.settings().unwrap();
        settings.tcp_port = 4443;
        app.db.save_settings(&settings).unwrap();
        key(&mut app, KeyCode::Char('i'));
        for c in backup.to_str().unwrap().chars() {
            key(&mut app, KeyCode::Char(c));
        }
        key(&mut app, KeyCode::Enter);
        assert_eq!(app.db.settings().unwrap().tcp_port, 4443);
        key(&mut app, KeyCode::Char('y'));
        assert_eq!(app.db.settings().unwrap().tcp_port, 443);
        drop(app);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
