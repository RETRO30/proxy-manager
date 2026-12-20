use std::collections::VecDeque;

use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Toggle,
    Quit,
    None,
}

#[derive(Default)]
pub struct Ui {
    button: Rect,
    log_area: Rect,
    scroll_from_bottom: usize,
    log_count: usize,
    visible_logs: usize,
}

impl Ui {
    pub fn draw(
        &mut self,
        frame: &mut Frame,
        running: bool,
        address: &str,
        outbound: &str,
        mode: &str,
        logs: &VecDeque<String>,
    ) {
        let area = frame.area();
        let [header, button, journal, footer] = Layout::vertical([
            Constraint::Length(u16::from(area.height >= 8) * 4),
            Constraint::Length(u16::from(area.height >= 2)),
            Constraint::Min(0),
            Constraint::Length(u16::from(area.height >= 1)),
        ])
        .areas(area);

        let status_color = if running { Color::Green } else { Color::Yellow };
        let status = if running { "Running" } else { "Stopped" };
        let heading = Paragraph::new(vec![
            Line::from(vec![
                Span::styled(
                    "proxy-manager  ",
                    Style::default().add_modifier(Modifier::BOLD),
                ),
                Span::styled(status, Style::default().fg(status_color)),
            ]),
            Line::from(format!("SOCKS5   {address}")),
            Line::from(format!("Default  {outbound}")),
            Line::from(format!("Mode     {mode}")),
        ]);
        frame.render_widget(heading, header);

        self.button = button;
        let label = if running { " Stop " } else { " Start " };
        let button_width = label.chars().count() as u16;
        self.button.width = self.button.width.min(button_width);
        frame.render_widget(
            Paragraph::new(label).style(
                Style::default()
                    .fg(status_color)
                    .add_modifier(Modifier::REVERSED | Modifier::BOLD),
            ),
            self.button,
        );
        if header.height == 0 && button.width > self.button.width {
            let compact_status = Rect {
                x: button.x.saturating_add(self.button.width),
                width: button.width - self.button.width,
                ..button
            };
            frame.render_widget(Paragraph::new(status), compact_status);
        }

        self.log_area = journal;
        let journal_block = if journal.width >= 3 && journal.height >= 3 {
            Block::default().borders(Borders::ALL).title(" Logs ")
        } else {
            Block::default()
        };
        let inner = journal_block.inner(journal);
        // Scroll by display line, including wrapped error messages.
        let width = usize::from(inner.width.max(1));
        let mut lines = Vec::new();
        for message in logs {
            let mut start = 0;
            for (index, (pos, _)) in message.char_indices().enumerate() {
                if index > 0 && index % width == 0 {
                    lines.push(Line::from(&message[start..pos]));
                    start = pos;
                }
            }
            lines.push(Line::from(&message[start..]));
        }
        self.log_count = lines.len();
        self.visible_logs = usize::from(inner.height);
        self.scroll_from_bottom = self.scroll_from_bottom.min(self.max_scroll());
        let end = self.log_count.saturating_sub(self.scroll_from_bottom);
        let start = end.saturating_sub(self.visible_logs);
        let visible = lines.drain(start..end).collect::<Vec<_>>();
        frame.render_widget(Paragraph::new(visible).block(journal_block), journal);

        let help = if area.width >= 64 {
            "Space/Enter toggle · ↑↓/PgUp/PgDn scroll · q/Ctrl-C quit"
        } else {
            "Space/Enter · q/Ctrl-C"
        };
        frame.render_widget(
            Paragraph::new(help).style(Style::default().add_modifier(Modifier::DIM)),
            footer,
        );
    }

    pub fn handle(&mut self, event: Event) -> Action {
        match event {
            Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
                KeyCode::Char('q') | KeyCode::Esc => return Action::Quit,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Action::Quit;
                }
                KeyCode::Char(' ') | KeyCode::Enter if key.kind == KeyEventKind::Press => {
                    return Action::Toggle;
                }
                KeyCode::Up => self.scroll_up(1),
                KeyCode::Down => self.scroll_down(1),
                KeyCode::PageUp => self.scroll_up(self.visible_logs.max(1)),
                KeyCode::PageDown => self.scroll_down(self.visible_logs.max(1)),
                KeyCode::Home => self.scroll_from_bottom = self.max_scroll(),
                KeyCode::End => self.scroll_from_bottom = 0,
                _ => {}
            },
            Event::Mouse(mouse) => match mouse.kind {
                MouseEventKind::Down(MouseButton::Left)
                    if contains(self.button, mouse.column, mouse.row) =>
                {
                    return Action::Toggle;
                }
                MouseEventKind::ScrollUp if contains(self.log_area, mouse.column, mouse.row) => {
                    self.scroll_up(3);
                }
                MouseEventKind::ScrollDown if contains(self.log_area, mouse.column, mouse.row) => {
                    self.scroll_down(3);
                }
                _ => {}
            },
            _ => {}
        }
        Action::None
    }

    fn max_scroll(&self) -> usize {
        self.log_count.saturating_sub(self.visible_logs)
    }

    fn scroll_up(&mut self, amount: usize) {
        self.scroll_from_bottom = self
            .scroll_from_bottom
            .saturating_add(amount)
            .min(self.max_scroll());
    }

    fn scroll_down(&mut self, amount: usize) {
        self.scroll_from_bottom = self.scroll_from_bottom.saturating_sub(amount);
    }
}

fn contains(area: Rect, x: u16, y: u16) -> bool {
    x >= area.x && x < area.right() && y >= area.y && y < area.bottom()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crossterm::event::{KeyEvent, MouseEvent};
    use ratatui::{Terminal, backend::TestBackend};

    #[test]
    fn keyboard_commands() {
        let mut ui = Ui::default();
        for code in [KeyCode::Char(' '), KeyCode::Enter] {
            assert_eq!(
                ui.handle(Event::Key(KeyEvent::new(code, KeyModifiers::NONE))),
                Action::Toggle
            );
        }
        assert_eq!(
            ui.handle(Event::Key(KeyEvent::new(
                KeyCode::Char('q'),
                KeyModifiers::NONE
            ))),
            Action::Quit
        );
        assert_eq!(
            ui.handle(Event::Key(KeyEvent::new(
                KeyCode::Char('c'),
                KeyModifiers::CONTROL
            ))),
            Action::Quit
        );
        assert_eq!(
            ui.handle(Event::Key(KeyEvent::new_with_kind(
                KeyCode::Enter,
                KeyModifiers::NONE,
                KeyEventKind::Release
            ))),
            Action::None
        );
    }

    #[test]
    fn journal_scroll_and_button_hit_test() {
        let mut ui = Ui::default();
        let mut terminal = Terminal::new(TestBackend::new(80, 14)).unwrap();
        let logs = (0..20).map(|i| format!("Entry {i}")).collect();
        terminal
            .draw(|frame| {
                ui.draw(
                    frame,
                    false,
                    "127.0.0.1:1080",
                    "direct",
                    "SOCKS5 only",
                    &logs,
                )
            })
            .unwrap();
        assert_eq!(
            ui.handle(Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE))),
            Action::None
        );
        assert_eq!(ui.scroll_from_bottom, 1);
        ui.handle(Event::Key(KeyEvent::new(KeyCode::Home, KeyModifiers::NONE)));
        assert_eq!(ui.scroll_from_bottom, ui.max_scroll());
        ui.handle(Event::Key(KeyEvent::new(KeyCode::End, KeyModifiers::NONE)));
        assert_eq!(ui.scroll_from_bottom, 0);
        let event = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: ui.button.x,
            row: ui.button.y,
            modifiers: KeyModifiers::NONE,
        };
        assert_eq!(ui.handle(Event::Mouse(event)), Action::Toggle);
        assert_eq!(
            ui.handle(Event::Mouse(MouseEvent {
                column: ui.button.right(),
                ..event
            })),
            Action::None
        );
    }

    #[test]
    fn tiny_terminal() {
        let mut terminal = Terminal::new(TestBackend::new(1, 1)).unwrap();
        let mut ui = Ui::default();
        terminal
            .draw(|frame| ui.draw(frame, false, "", "", "SOCKS5 only", &VecDeque::new()))
            .unwrap();
        assert_eq!(
            ui.handle(Event::Key(KeyEvent::new(
                KeyCode::Enter,
                KeyModifiers::NONE
            ))),
            Action::Toggle
        );
    }
}
