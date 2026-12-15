from pathlib import Path

path = Path(__file__).resolve().parent / "portal" / "views.py"
text = path.read_text(encoding="utf-8")

start = text.find("            elif action == 'add_question':")
end = text.find("            elif action == 'edit_question':", start)
if start < 0 or end < 0:
    raise SystemExit("Could not safely find the add_question block. No changes made.")

new_block = '''            elif action == 'save_draft_questions':
                bank_id = integer(request.POST, 'bank_id')
                bank = one('SELECT * FROM coe_question_banks WHERE id=%s', [bank_id])
                if not bank or is_admin or int(bank['trainer_user_id']) != int(u['id']):
                    raise ValueError('Question Bank not found or access denied.')
                if bank['status'] not in ('draft', 'revision_required'):
                    raise ValueError('Only draft or revision-requested banks can be edited.')

                fields = [
                    request.POST.getlist('question_text[]'),
                    request.POST.getlist('option_a[]'),
                    request.POST.getlist('option_b[]'),
                    request.POST.getlist('option_c[]'),
                    request.POST.getlist('option_d[]'),
                    request.POST.getlist('correct_option[]'),
                    request.POST.getlist('unit_name[]'),
                    request.POST.getlist('difficulty[]'),
                ]
                if len({len(x) for x in fields}) != 1:
                    raise ValueError('Some question fields are missing. Check every question card.')
                if not fields[0]:
                    raise ValueError('Add at least one question before saving the draft.')

                prepared = []
                for i in range(len(fields[0])):
                    qtext = fields[0][i].strip()
                    opts = [fields[j][i].strip() for j in range(1, 5)]
                    correct = fields[5][i].strip().upper()
                    unit = fields[6][i].strip()[:120]
                    difficulty = fields[7][i].strip().lower()
                    if not qtext or not all(opts):
                        raise ValueError(f'Complete the question and all four options in Question {i + 1}.')
                    if correct not in ('A', 'B', 'C', 'D'):
                        raise ValueError(f'Select the correct answer in Question {i + 1}.')
                    if difficulty not in ('easy', 'medium', 'hard'):
                        difficulty = 'medium'
                    prepared.append((qtext[:5000], *[x[:1000] for x in opts], correct, unit, difficulty))

                with transaction.atomic():
                    execute('DELETE FROM coe_questions WHERE bank_id=%s', [bank_id])
                    for item in prepared:
                        execute(
                            '''INSERT INTO coe_questions
                            (bank_id,question_text,option_a,option_b,option_c,option_d,
                             correct_option,unit_name,difficulty,marks)
                            VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,1)''',
                            [bank_id] + list(item),
                        )
                    execute("UPDATE coe_question_banks SET status='draft', admin_comment='' WHERE id=%s", [bank_id])
                messages.success(request, f'Draft saved successfully: {len(prepared)} question(s).')
'''
text = text[:start] + new_block + text[end:]
backup = path.with_name("views.py.before_question_bank_draft.bak")
if not backup.exists():
    backup.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
path.write_text(text, encoding="utf-8")
print("Updated only the Question Bank question-saving handler.")
print("Backup:", backup.name)
