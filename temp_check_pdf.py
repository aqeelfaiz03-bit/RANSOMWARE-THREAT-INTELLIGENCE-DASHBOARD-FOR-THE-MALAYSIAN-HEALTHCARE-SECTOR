import os

pdf_path = r"c:\Users\aqeel\Downloads\FYP 1 REPORT MUHAMMAD AQEEL FAIZ.pdf"

if os.path.exists(pdf_path):
    try:
        import PyPDF2
        with open(pdf_path, 'rb') as file:
            reader = PyPDF2.PdfReader(file)
            text = ''
            for page in reader.pages:
                text += page.extract_text() + '\n'
        print(text)
    except ImportError:
        print("PyPDF2 not installed")
    except Exception as e:
        print(f"Error reading PDF: {e}")
else:
    print("PDF file not found")