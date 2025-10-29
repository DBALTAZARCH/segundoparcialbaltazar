from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime

app = Flask(__name__)
app.secret_key = 'clave_secreta_segura'  # Cambiar en producción

# ---------------------------
# CREAR BASE DE DATOS SI NO EXISTE
# ---------------------------
def init_db():
    conn = sqlite3.connect('blog.db')
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')

    conn.commit()
    conn.close()

init_db()

# ---------------------------
# RUTA PRINCIPAL – LISTA DE POSTS
# ---------------------------
@app.route('/')
def index():
    conn = sqlite3.connect('blog.db')
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute('''
        SELECT posts.*, users.username 
        FROM posts JOIN users ON posts.user_id = users.id 
        ORDER BY posts.created_at DESC
    ''')
    posts = cursor.fetchall()
    conn.close()
    return render_template('index.html', posts=posts)

# ---------------------------
# REGISTRO DE USUARIO
# ---------------------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        if not username or not password:
            flash('Todos los campos son obligatorios')
            return redirect(url_for('register'))

        conn = sqlite3.connect('blog.db')
        cursor = conn.cursor()
        cursor.execute('SELECT id FROM users WHERE username = ?', (username,))
        existing_user = cursor.fetchone()

        if existing_user:
            flash('El usuario ya existe')
            conn.close()
            return redirect(url_for('register'))

        hashed_pw = generate_password_hash(password)
        cursor.execute('INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)',
                       (username, hashed_pw, datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
        conn.commit()
        conn.close()
        flash('Usuario registrado correctamente. Inicie sesión.')
        return redirect(url_for('login'))

    return render_template('register.html')

# ---------------------------
# LOGIN DE USUARIO
# ---------------------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect('blog.db')
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
        user = cursor.fetchone()
        conn.close()

        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            flash('Inicio de sesión exitoso')
            return redirect(url_for('dashboard'))
        else:
            flash('Usuario o contraseña incorrectos')

    return render_template('login.html')

# ---------------------------
# LOGOUT
# ---------------------------
@app.route('/logout')
def logout():
    session.clear()
    flash('Sesión cerrada')
    return redirect(url_for('index'))

# ---------------------------
# DASHBOARD – SOLO USUARIOS LOGUEADOS
# ---------------------------
@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        flash('Debe iniciar sesión')
        return redirect(url_for('login'))

    conn = sqlite3.connect('blog.db')
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM posts WHERE user_id = ? ORDER BY created_at DESC', (session['user_id'],))
    posts = cursor.fetchall()
    conn.close()

    return render_template('dashboard.html', posts=posts)

# ---------------------------
# CREAR NUEVO POST
# ---------------------------
@app.route('/create_post', methods=['GET', 'POST'])
def create_post():
    if 'user_id' not in session:
        flash('Debe iniciar sesión')
        return redirect(url_for('login'))

    if request.method == 'POST':
        title = request.form['title']
        content = request.form['content']

        if not title or not content:
            flash('Todos los campos son obligatorios')
            return redirect(url_for('create_post'))

        conn = sqlite3.connect('blog.db')
        cursor = conn.cursor()
        cursor.execute('INSERT INTO posts (title, content, user_id, created_at) VALUES (?, ?, ?, ?)',
                       (title, content, session['user_id'], datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
        conn.commit()
        conn.close()
        flash('Post creado exitosamente')
        return redirect(url_for('dashboard'))

    return render_template('create_post.html')

# ---------------------------
# EDITAR POST
# ---------------------------
@app.route('/edit_post/<int:id>', methods=['GET', 'POST'])
def edit_post(id):
    if 'user_id' not in session:
        flash('Debe iniciar sesión')
        return redirect(url_for('login'))

    conn = sqlite3.connect('blog.db')
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM posts WHERE id = ? AND user_id = ?', (id, session['user_id']))
    post = cursor.fetchone()

    if not post:
        flash('No se encontró el post o no tiene permisos para editarlo')
        conn.close()
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        title = request.form['title']
        content = request.form['content']
        cursor.execute('UPDATE posts SET title = ?, content = ? WHERE id = ?', (title, content, id))
        conn.commit()
        conn.close()
        flash('Post actualizado correctamente')
        return redirect(url_for('dashboard'))

    conn.close()
    return render_template('edit_post.html', post=post)

# ---------------------------
# ELIMINAR POST
# ---------------------------
@app.route('/delete_post/<int:id>')
def delete_post(id):
    if 'user_id' not in session:
        flash('Debe iniciar sesión')
        return redirect(url_for('login'))

    conn = sqlite3.connect('blog.db')
    cursor = conn.cursor()
    cursor.execute('DELETE FROM posts WHERE id = ? AND user_id = ?', (id, session['user_id']))
    conn.commit()
    conn.close()
    flash('Post eliminado')
    return redirect(url_for('dashboard'))

# ---------------------------
# EJECUTAR APP
# ---------------------------
if __name__ == '__main__':
    app.run(debug=True, port=5001)
