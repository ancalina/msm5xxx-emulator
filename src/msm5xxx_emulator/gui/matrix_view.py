"""Native Tk view of physical matrix contacts and their keypad roles."""
import tkinter as tk
from tkinter import messagebox, ttk


def cell_text(code, bindings, roles, row, column):
    names = {role['bit']: role['accessible_name'] for role in roles}
    routes = [b for b in bindings if b['row'] == row and b['column'] == column]
    known = {**{n: chr(n) for n in range(0x30, 0x3a)}, 0x2a: '*', 0x23: '#',
             0x50: 'SEND', 0x51: 'END', 0x52: 'CLR'}
    name = known.get(code, '–')
    if routes:
        name += ' · ' + ', '.join(f"{names.get(b['bit'], str(b['bit']))} ({b['source']})" for b in routes)
    value = '–' if code is None else f'0x{code:02X}'
    return f'{value}\n{name}', f'Row {row}, column {column}: {value}, {name}'


class MatrixWindow:
    def __init__(self, owner, backend):
        self.owner, self.backend = owner, backend
        self.grid = backend.session_matrix()
        self.bindings = backend.session_matrix_bindings()
        self.roles = backend.ui_layout(all_keys=True)['keys']
        self.held = None
        self.window = tk.Toplevel(owner.root)
        self.window.title('Input Matrix')
        self.window.transient(owner.root)
        self.window.protocol('WM_DELETE_WINDOW', self.close)
        self.window.bind('<FocusOut>', self._focus_out, add='+')
        self.edit = tk.BooleanVar(master=self.window)
        bar = ttk.Frame(self.window, padding=8)
        bar.pack(fill='x')
        self.reset = ttk.Button(bar, text='Reset All', command=self.reset_all)
        self.reset.pack(side='left')
        ttk.Checkbutton(bar, text='Edit Bindings', variable=self.edit, command=self.toggle).pack(side='right')
        self.note = ttk.Label(self.window, padding=8)
        self.note.pack()
        self.cells = {}
        table = ttk.Frame(self.window, padding=8)
        table.pack(fill='both', expand=True)
        if self.grid is None:
            ttk.Label(table, text='No input matrix was detected for this firmware.').grid()
        else:
            for column in range(self.grid['columns']):
                ttk.Label(table, text=f'Column {column}').grid(row=0, column=column + 1)
            for row in range(self.grid['rows']):
                ttk.Label(table, text=f'Row {row}').grid(row=row + 1, column=0)
                for column in range(self.grid['columns']):
                    button = ttk.Button(table, takefocus=True)
                    button.grid(row=row + 1, column=column + 1, sticky='nsew', padx=2, pady=2)
                    button.bind('<ButtonPress-1>', lambda e, r=row, c=column: self.press(r, c))
                    button.bind('<ButtonRelease-1>', lambda e: self.release())
                    button.bind('<KeyPress-space>', lambda e, r=row, c=column: self.press(r, c))
                    button.bind('<KeyRelease-space>', lambda e: self.release())
                    self.cells[row, column] = button
                    owner._bind_text_tooltip(button, lambda r=row, c=column: self.description(r, c)[1])
        self.render()

    def description(self, row, column):
        return cell_text(self.grid['codes'][row][column], self.bindings, self.roles, row, column)

    def render(self):
        self.reset.configure(state='normal' if self.edit.get() and self.grid else 'disabled')
        self.note.configure(text='Choose a cell to assign a keypad role.' if self.edit.get() else 'Press and hold a cell to send its contact.')
        for (row, column), button in self.cells.items():
            button.configure(text=self.description(row, column)[0])

    def error(self, error):
        messagebox.showerror('Input Matrix', str(error), parent=self.window)

    def toggle(self):
        self.release()
        self.owner._release_all()
        self.render()

    def press(self, row, column):
        if self.edit.get():
            self.choose(row, column)
        elif self.held != (row, column):
            self.release()
            try:
                if self.backend.session_contact(row, column, True):
                    self.held = (row, column)
                else:
                    self.error('The matrix contact could not be closed.')
            except Exception as error:
                self.error(error)
        return 'break'

    def release(self):
        if self.held is not None:
            row, column = self.held
            self.held = None
            try:
                self.backend.session_contact(row, column, False)
            except Exception as error:
                self.error(error)
        return 'break'

    def _focus_out(self, event):
        def check():
            focus = self.window.focus_get()
            if focus is None or focus.winfo_toplevel() is not self.window:
                self.release()
        self.window.after_idle(check)

    def close(self):
        self.release()
        self.window.destroy()

    def choose(self, row, column):
        dialog = tk.Toplevel(self.window)
        dialog.title(f'Row {row}, column {column}')
        dialog.transient(self.window)
        ttk.Label(dialog, text='Choose a keypad role').pack(padx=8, pady=8)
        choices = [role['accessible_name'] for role in self.roles]
        selected = tk.StringVar(master=dialog, value=choices[0] if choices else '')
        chooser = ttk.Combobox(dialog, textvariable=selected, values=choices, state='readonly')
        chooser.pack(padx=8, pady=4)
        def save(bit):
            try:
                self.bindings = self.backend.session_set_matrix_binding(row, column, bit)
                self.refresh()
                dialog.destroy()
            except Exception as error:
                self.error(error)
        buttons = ttk.Frame(dialog, padding=8)
        buttons.pack()
        ttk.Button(buttons, text='Assign', command=lambda: save(self.roles[chooser.current()]['bit'])).pack(side='left')
        ttk.Button(buttons, text='Reset Cell', command=lambda: save(None)).pack(side='left')
        ttk.Button(buttons, text='Cancel', command=dialog.destroy).pack(side='left')
        dialog.grab_set()
        chooser.focus_set()

    def refresh(self):
        self.backend.session_keys()
        self.roles = self.backend.ui_layout(all_keys=True)['keys']
        self.render()

    def reset_all(self):
        if messagebox.askyesno('Reset All', 'Remove all matrix assignments for this firmware?', parent=self.window):
            try:
                self.bindings = self.backend.session_reset_matrix_bindings()
                self.refresh()
            except Exception as error:
                self.error(error)
