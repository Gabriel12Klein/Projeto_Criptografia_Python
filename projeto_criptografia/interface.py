import os
import json
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext

from chaves import gerar_chaves, ARQUIVO_CHAVE_AES
from criptografia import criptografar_arquivo
from descriptografia import descriptografar_arquivo


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PASTA_ARQUIVOS = os.path.join(BASE_DIR, "arquivos")


class AppCriptografia:
    def __init__(self, root):
        self.root = root
        self.root.title("Sistema de Criptografia de Arquivos - AES")
        self.root.geometry("1200x720")
        self.root.configure(bg="#f4f6f8")

        os.makedirs(PASTA_ARQUIVOS, exist_ok=True)

        self.arquivo_original = ""
        self.arquivo_criptografado = ""

        self.criar_interface()
        self.preencher_caminho_padrao()

    def criar_interface(self):
        titulo = tk.Label(
            self.root,
            text="Sistema de Criptografia de Arquivos",
            font=("Segoe UI", 22, "bold"),
            bg="#f4f6f8",
            fg="#1f2937"
        )
        titulo.pack(pady=(15, 5))

        subtitulo = tk.Label(
            self.root,
            text="AES para proteger o arquivo e SHA-256 para integridade",
            font=("Segoe UI", 11),
            bg="#f4f6f8",
            fg="#4b5563"
        )
        subtitulo.pack(pady=(0, 15))

        topo = tk.Frame(self.root, bg="#f4f6f8")
        topo.pack(fill="x", padx=20)

        btn_gerar = tk.Button(
            topo,
            text="Gerar Chave_AES.pem",
            font=("Segoe UI", 10, "bold"),
            width=20,
            bg="#2563eb",
            fg="white",
            command=self.acao_gerar_chaves
        )
        btn_gerar.pack(side="left", padx=5, pady=5)

        btn_sair = tk.Button(
            topo,
            text="Sair",
            font=("Segoe UI", 10, "bold"),
            width=12,
            bg="#dc2626",
            fg="white",
            command=self.root.quit
        )
        btn_sair.pack(side="right", padx=5, pady=5)

        principal = tk.Frame(self.root, bg="#f4f6f8")
        principal.pack(fill="both", expand=True, padx=20, pady=15)

        # =========================
        # LADO ESQUERDO
        # =========================
        frame_esq = tk.LabelFrame(
            principal,
            text="Criptografia",
            font=("Segoe UI", 11, "bold"),
            bg="white",
            fg="#111827",
            padx=10,
            pady=10
        )
        frame_esq.pack(side="left", fill="both", expand=True, padx=(0, 10))

        linha_arq = tk.Frame(frame_esq, bg="white")
        linha_arq.pack(fill="x", pady=5)

        self.entry_arquivo_original = tk.Entry(
            linha_arq,
            font=("Segoe UI", 10),
            width=55
        )
        self.entry_arquivo_original.pack(side="left", fill="x", expand=True, padx=(0, 8))

        btn_sel_original = tk.Button(
            linha_arq,
            text="Selecionar Arquivo",
            font=("Segoe UI", 10),
            command=self.selecionar_arquivo_original
        )
        btn_sel_original.pack(side="right")

        tk.Label(
            frame_esq,
            text="Conteúdo original:",
            font=("Segoe UI", 10, "bold"),
            bg="white"
        ).pack(anchor="w", pady=(10, 5))

        self.txt_original = scrolledtext.ScrolledText(
            frame_esq,
            height=24,
            font=("Consolas", 10),
            wrap="word"
        )
        self.txt_original.pack(fill="both", expand=True, pady=(0, 10))

        btn_criptografar = tk.Button(
            frame_esq,
            text="Criptografar Arquivo",
            font=("Segoe UI", 10, "bold"),
            bg="#16a34a",
            fg="white",
            height=2,
            command=self.acao_criptografar
        )
        btn_criptografar.pack(fill="x", pady=(5, 10))

        # =========================
        # LADO DIREITO
        # =========================
        frame_dir = tk.LabelFrame(
            principal,
            text="Descriptografia",
            font=("Segoe UI", 11, "bold"),
            bg="white",
            fg="#111827",
            padx=10,
            pady=10
        )
        frame_dir.pack(side="right", fill="both", expand=True, padx=(10, 0))

        linha_enc = tk.Frame(frame_dir, bg="white")
        linha_enc.pack(fill="x", pady=5)

        self.entry_arquivo_enc = tk.Entry(
            linha_enc,
            font=("Segoe UI", 10),
            width=55
        )
        self.entry_arquivo_enc.pack(side="left", fill="x", expand=True, padx=(0, 8))

        btn_sel_enc = tk.Button(
            linha_enc,
            text="Selecionar .enc",
            font=("Segoe UI", 10),
            command=self.selecionar_arquivo_enc
        )
        btn_sel_enc.pack(side="right")

        tk.Label(
            frame_dir,
            text="Conteúdo do arquivo criptografado:",
            font=("Segoe UI", 10, "bold"),
            bg="white"
        ).pack(anchor="w", pady=(10, 5))

        self.txt_enc = scrolledtext.ScrolledText(
            frame_dir,
            height=24,
            font=("Consolas", 10),
            wrap="word"
        )
        self.txt_enc.pack(fill="both", expand=True, pady=(0, 10))

        btn_descriptografar = tk.Button(
            frame_dir,
            text="Descriptografar Arquivo",
            font=("Segoe UI", 10, "bold"),
            bg="#ea580c",
            fg="white",
            height=2,
            command=self.acao_descriptografar
        )
        btn_descriptografar.pack(fill="x", pady=(5, 10))

    def preencher_caminho_padrao(self):
        self.entry_arquivo_original.delete(0, tk.END)
        self.entry_arquivo_original.insert(0, PASTA_ARQUIVOS + os.sep)

        self.entry_arquivo_enc.delete(0, tk.END)
        self.entry_arquivo_enc.insert(0, PASTA_ARQUIVOS + os.sep)

    def ler_arquivo_como_texto(self, caminho, limite=5000):
        try:
            with open(caminho, "r", encoding="utf-8") as f:
                conteudo = f.read(limite)
                if f.read(1):
                    conteudo += "\n\n... [conteúdo truncado]"
                return conteudo
        except Exception:
            return "Arquivo binário ou incompatível com visualização textual."

    def selecionar_arquivo_original(self):
        caminho = filedialog.askopenfilename(
            title="Selecione o arquivo original",
            initialdir=PASTA_ARQUIVOS
        )
        if not caminho:
            return

        self.arquivo_original = caminho
        self.entry_arquivo_original.delete(0, tk.END)
        self.entry_arquivo_original.insert(0, caminho)

        conteudo = self.ler_arquivo_como_texto(caminho)
        self.txt_original.delete("1.0", tk.END)
        self.txt_original.insert(tk.END, conteudo)

    def selecionar_arquivo_enc(self):
        caminho = filedialog.askopenfilename(
            title="Selecione o arquivo criptografado",
            initialdir=PASTA_ARQUIVOS,
            filetypes=[("Arquivos criptografados", "*.enc"), ("Todos os arquivos", "*.*")]
        )
        if not caminho:
            return

        self.arquivo_criptografado = caminho
        self.entry_arquivo_enc.delete(0, tk.END)
        self.entry_arquivo_enc.insert(0, caminho)

        try:
            with open(caminho, "r", encoding="utf-8") as f:
                conteudo = f.read(5000)
                if f.read(1):
                    conteudo += "\n\n... [conteúdo truncado]"
        except Exception:
            conteudo = "Não foi possível exibir o conteúdo do arquivo .enc."

        self.txt_enc.delete("1.0", tk.END)
        self.txt_enc.insert(tk.END, conteudo)

    def acao_gerar_chaves(self):
        try:
            gerar_chaves()
            messagebox.showinfo(
                "Sucesso",
                "Chave AES gerada com sucesso!\n\n"
                f"Arquivo criado:\n- {ARQUIVO_CHAVE_AES}"
            )
        except Exception as e:
            messagebox.showerror("Erro", f"Erro ao gerar a chave AES:\n{e}")

    def acao_criptografar(self):
        try:
            caminho_arquivo = self.entry_arquivo_original.get().strip()
            if not caminho_arquivo or os.path.isdir(caminho_arquivo):
                messagebox.showwarning("Aviso", "Selecione um arquivo para criptografar.")
                return

            caminho_chave = filedialog.askopenfilename(
                title="Selecione a chave AES (.pem)",
                initialdir=os.path.dirname(ARQUIVO_CHAVE_AES),
                filetypes=[("Arquivos PEM", "*.pem"), ("Todos os arquivos", "*.*")]
            )
            if not caminho_chave:
                return

            caminho_saida = criptografar_arquivo(caminho_arquivo, caminho_chave)

            try:
                with open(caminho_saida, "r", encoding="utf-8") as f:
                    conteudo = f.read(5000)
                    if f.read(1):
                        conteudo += "\n\n... [conteúdo truncado]"
            except Exception:
                conteudo = "Não foi possível exibir o conteúdo do arquivo criptografado."

            self.entry_arquivo_enc.delete(0, tk.END)
            self.entry_arquivo_enc.insert(0, caminho_saida)

            self.txt_enc.delete("1.0", tk.END)
            self.txt_enc.insert(tk.END, conteudo)

            messagebox.showinfo(
                "Sucesso",
                f"Arquivo criptografado com sucesso!\n\nSalvo em:\n{caminho_saida}"
            )

        except Exception as e:
            messagebox.showerror("Erro", f"Erro ao criptografar:\n{e}")

    def acao_descriptografar(self):
        try:
            caminho_arquivo_enc = self.entry_arquivo_enc.get().strip()
            if not caminho_arquivo_enc or os.path.isdir(caminho_arquivo_enc):
                messagebox.showwarning("Aviso", "Selecione um arquivo .enc para descriptografar.")
                return

            caminho_chave = filedialog.askopenfilename(
                title="Selecione a chave AES (.pem)",
                initialdir=os.path.dirname(ARQUIVO_CHAVE_AES),
                filetypes=[("Arquivos PEM", "*.pem"), ("Todos os arquivos", "*.*")]
            )
            if not caminho_chave:
                return

            with open(caminho_arquivo_enc, "r", encoding="utf-8") as f:
                pacote = json.load(f)

            nome_original = pacote.get("nome_original", "arquivo_restaurado")
            nome_base, extensao = os.path.splitext(nome_original)
            nome_sugerido = f"{nome_base}_descriptografado{extensao}"

            caminho_saida = filedialog.asksaveasfilename(
                title="Salvar arquivo descriptografado como",
                initialdir=PASTA_ARQUIVOS,
                initialfile=nome_sugerido,
                defaultextension=extensao,
                filetypes=[(f"Arquivos {extensao}", f"*{extensao}"), ("Todos os arquivos", "*.*")]
            )
            if not caminho_saida:
                return

            dados_originais = descriptografar_arquivo(
                caminho_arquivo_enc,
                caminho_chave,
                caminho_saida
            )

            ext = os.path.splitext(caminho_saida)[1].lower()

            extensoes_binarias = {
                ".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp",
                ".pdf", ".mp3", ".wav", ".mp4", ".avi", ".mkv",
                ".zip", ".rar", ".7z", ".exe"
            }

            if ext in extensoes_binarias:
                conteudo = (
                    "Arquivo binário restaurado com sucesso.\n"
                    "Conteúdo não exibido na interface."
                )
            else:
                try:
                    conteudo = dados_originais.decode("utf-8")
                    if len(conteudo) > 5000:
                        conteudo = conteudo[:5000] + "\n\n... [conteúdo truncado]"
                except Exception:
                    conteudo = (
                        "Arquivo restaurado com sucesso, mas o conteúdo "
                        "não pode ser exibido como texto."
                    )

            self.entry_arquivo_original.delete(0, tk.END)
            self.entry_arquivo_original.insert(0, caminho_saida)

            self.txt_original.delete("1.0", tk.END)
            self.txt_original.insert(tk.END, conteudo)

            messagebox.showinfo(
                "Sucesso",
                f"Arquivo descriptografado com sucesso!\n\nSalvo em:\n{caminho_saida}"
            )

        except Exception:
            messagebox.showerror(
                "Erro de integridade",
                "Não foi possível descriptografar o arquivo.\n\n"
                "O arquivo criptografado pode ter sido modificado, corrompido,\n"
                "ou a chave AES selecionada está incorreta."
            )