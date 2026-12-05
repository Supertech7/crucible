#!/usr/bin/env python3
"""Generate a one-page PDF statistics report for the RV32 decompiler."""
from fpdf import FPDF


class Report(FPDF):
    def header(self):
        self.set_font("helvetica", "B", 16)
        self.cell(0, 10, "RISC-V RV32IMC Decompiler - Code Statistics", new_x="LMARGIN", new_y="NEXT")
        self.set_font("helvetica", "", 10)
        self.set_text_color(90)
        self.cell(0, 6, "F:\\Projects\\decompiler  |  C++20  |  138/138 tests passing", new_x="LMARGIN", new_y="NEXT")
        self.ln(4)

    def footer(self):
        self.set_y(-15)
        self.set_font("helvetica", "I", 8)
        self.set_text_color(120)
        self.cell(0, 10, f"Page {self.page_no()}/{{nb}}", align="C")


pdf = Report()
pdf.set_auto_page_break(auto=True, margin=15)
pdf.add_page()

# --- Lines of code ---
pdf.set_font("helvetica", "B", 12)
pdf.cell(0, 8, "Lines of Code", new_x="LMARGIN", new_y="NEXT")
pdf.set_font("helvetica", "", 10)

rows = [
    ("Component", "File(s)", "Lines"),
    ("Optimization & analysis passes", "src/passes.cpp", "7,711"),
    ("C emitter & control-flow structurer", "src/emit.cpp", "4,962"),
    ("CLI, call graph, output modes", "src/main.cpp", "1,615"),
    ("DWARF debug info", "src/dwarf.cpp", "1,584"),
    ("IR core", "src/ir.cpp", "1,106"),
    ("RV32IMC/RVC decoder", "src/riscv.cpp", "646"),
    ("Function discovery & CFG", "src/cfg.cpp", "673"),
    ("ELF/raw loader", "src/elf.cpp", "478"),
    ("Instruction emulator", "src/interp.cpp", "412"),
    ("SSA construction", "src/ssa.cpp", "368"),
    ("Public headers", "include/dc/*.hpp", "~1,060"),
]

widths = [62, 80, 30]
for i, (name, files, lines) in enumerate(rows):
    pdf.set_font("helvetica", "B" if i == 0 else "", 10)
    if i == 0:
        pdf.set_fill_color(55, 65, 80)
        pdf.set_text_color(255)
    else:
        pdf.set_fill_color(240, 243, 247) if i % 2 == 0 else pdf.set_fill_color(255, 255, 255)
        pdf.set_text_color(30)
    pdf.cell(widths[0], 7, name, border=0, fill=True)
    pdf.cell(widths[1], 7, files, border=0, fill=True)
    pdf.cell(widths[2], 7, lines, border=0, fill=True, align="R")
    pdf.ln()

pdf.set_text_color(30)
pdf.ln(2)
pdf.set_font("helvetica", "B", 11)
pdf.cell(0, 7, "Decompiler core (src/ + include/): ~20,600 lines", new_x="LMARGIN", new_y="NEXT")
pdf.set_font("helvetica", "", 10)
pdf.cell(0, 7, "Test code (tests/): ~8,700 lines", new_x="LMARGIN", new_y="NEXT")
pdf.set_font("helvetica", "B", 11)
pdf.cell(0, 7, "Total: ~29,300 lines", new_x="LMARGIN", new_y="NEXT")
pdf.ln(4)

# --- Audit stats ---
pdf.set_font("helvetica", "B", 12)
pdf.cell(0, 8, "Audit & Hardening Statistics", new_x="LMARGIN", new_y="NEXT")
pdf.set_font("helvetica", "", 10)

stats = [
    ("Documented bug fixes (this session)", "93"),
    ("  - High severity", "20"),
    ("  - Medium severity", "40"),
    ("  - Low severity", "33"),
    ("Combined lifetime fixes", "112"),
    ("CTest cases passing", "138 / 138"),
    ("Includes differential verification test", "yes"),
]
for label, value in stats:
    pdf.cell(110, 7, label)
    pdf.cell(0, 7, value, new_x="LMARGIN", new_y="NEXT")

pdf.ln(4)
pdf.set_font("helvetica", "B", 12)
pdf.cell(0, 8, "Largest Subsystems", new_x="LMARGIN", new_y="NEXT")
pdf.set_font("helvetica", "", 10)
pdf.multi_cell(0, 6,
    "passes.cpp alone accounts for ~38% of the codebase. It carries the interprocedural "
    "call-graph/signature analysis, SSA destruction into pseudo-registers, type and pointer "
    "recovery, constant/call folding, CSE, store forwarding, and switch recovery - the "
    "passes where most of the 93 documented fixes landed.")

pdf.output("decompiler_stats.pdf")
print("wrote decompiler_stats.pdf")
