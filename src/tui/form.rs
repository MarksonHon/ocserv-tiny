//! A modal form with text, password and choice fields.

use ratatui::Frame;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Rect};
use ratatui::style::{Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Wrap};
use zeroize::Zeroize;

pub enum Kind {
    Text,
    Password,
    Choice(Vec<String>),
}

pub struct Field {
    label: &'static str,
    pub value: String,
    kind: Kind,
}

impl Field {
    pub fn text(label: &'static str, value: impl Into<String>) -> Field {
        Field {
            label,
            value: value.into(),
            kind: Kind::Text,
        }
    }

    pub fn password(label: &'static str) -> Field {
        Field {
            label,
            value: String::new(),
            kind: Kind::Password,
        }
    }

    pub fn choice(label: &'static str, options: Vec<String>, selected: &str) -> Field {
        let value = if options.iter().any(|o| o == selected) {
            selected.into()
        } else {
            options.first().cloned().unwrap_or_default()
        };
        Field {
            label,
            value,
            kind: Kind::Choice(options),
        }
    }
}

impl Drop for Field {
    fn drop(&mut self) {
        if matches!(self.kind, Kind::Password) {
            self.value.zeroize();
        }
    }
}

pub enum Outcome {
    Continue,
    Cancel,
    Submit,
}

pub struct Form {
    title: String,
    pub fields: Vec<Field>,
    selected: usize,
    pub error: String,
}

impl Form {
    pub fn new(title: impl Into<String>, fields: Vec<Field>) -> Form {
        Form {
            title: title.into(),
            fields,
            selected: 0,
            error: String::new(),
        }
    }

    fn step(&mut self, forward: bool) {
        let count = self.fields.len();
        self.selected = (self.selected + if forward { 1 } else { count - 1 }) % count;
    }

    pub fn handle(&mut self, key: KeyEvent) -> Outcome {
        let field = &mut self.fields[self.selected];
        match key.code {
            KeyCode::Esc => return Outcome::Cancel,
            KeyCode::Enter => return Outcome::Submit,
            KeyCode::Tab | KeyCode::Down => self.step(true),
            KeyCode::BackTab | KeyCode::Up => self.step(false),
            KeyCode::Left | KeyCode::Right => {
                if let Kind::Choice(options) = &field.kind
                    && let Some(at) = options.iter().position(|o| *o == field.value)
                {
                    let step = if key.code == KeyCode::Right {
                        1
                    } else {
                        options.len() - 1
                    };
                    field.value = options[(at + step) % options.len()].clone();
                }
            }
            KeyCode::Backspace if !matches!(field.kind, Kind::Choice(_)) => {
                field.value.pop();
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                if !matches!(field.kind, Kind::Choice(_)) {
                    field.value.clear();
                }
            }
            KeyCode::Char(c) if !matches!(field.kind, Kind::Choice(_)) => field.value.push(c),
            _ => {}
        }
        Outcome::Continue
    }

    pub fn draw_question(frame: &mut Frame, question: &str) {
        let popup = frame
            .area()
            .centered(Constraint::Max(76), Constraint::Length(4));
        frame.render_widget(Clear, popup);
        frame.render_widget(
            Paragraph::new(question)
                .wrap(Wrap { trim: true })
                .block(Block::bordered()),
            popup,
        );
    }

    pub fn draw(&self, frame: &mut Frame) {
        let area = frame.area();
        let height = (self.fields.len() + 6) as u16;
        let popup: Rect = area.centered(Constraint::Max(76), Constraint::Length(height));
        frame.render_widget(Clear, popup);
        let width = self.fields.iter().map(|f| f.label.len()).max().unwrap_or(0);
        let mut lines: Vec<Line> = self
            .fields
            .iter()
            .enumerate()
            .map(|(index, field)| {
                let shown = match field.kind {
                    Kind::Password => "*".repeat(field.value.chars().count()),
                    Kind::Choice(_) => format!("< {} >", field.value),
                    Kind::Text => field.value.clone(),
                };
                let active = index == self.selected;
                let style = if active {
                    Style::new().reversed()
                } else {
                    Style::new()
                };
                let cursor = if active { "_" } else { "" };
                Line::from(vec![
                    Span::raw(format!("{:width$}  ", field.label)),
                    Span::styled(format!("{shown}{cursor}"), style),
                ])
            })
            .collect();
        lines.push(Line::default());
        lines.push(Line::from(
            "Enter save  Esc cancel  Tab next  Ctrl-U clear".dim(),
        ));
        lines.push(Line::from(self.error.as_str().red()));
        let block = Block::bordered().title(format!(" {} ", self.title));
        frame.render_widget(
            Paragraph::new(lines)
                .block(block)
                .wrap(Wrap { trim: false }),
            popup,
        );
    }
}
