from typing_extensions import Required

from flask import Blueprint, render_template, redirect, url_for, request, flash, current_app

from werkzeug.security import generate_password_hash, check_password_hash

from flask_security import login_required
from flask_security.utils import login_user, logout_user

from .models import User
from . import db, user_datastore


auth = Blueprint('auth', __name__, url_prefix = '/security')

@auth.route('/login')
def login():
    return render_template('/security/login.html')

@auth.route('/login', methods = ['POST'])
def login_post():
    email = request.form.get('email')
    password = request.form.get('password')
    remember = True if request.form.get('remember') else False

    user = User.query.filter_by(email = email).first()

    if not user or not check_password_hash(user.password, password):
        current_app.logger.warning(f'Credenciales incorrectas para el usuario {email}')
        flash("El usuario y/o contraseña son incorrectos")
        return redirect(url_for("auth.login"))
    
    login_user(user, remember = remember)

    current_app.logger.info(f'ACCESO: Usuario ID: {user.id} - Email: {user.email} inició sesión')

    return redirect(url_for('main.profile'))

@auth.route('/register')
def register():
    return render_template('security/register.html')

@auth.route('/register', methods = ['POST'])
def register_post():
    email = request.form.get('email')
    name = request.form.get('name')
    password = request.form.get('password')

    user = User.query.filter_by(email = email).first()

    if user:
        flash("Ya existe un usuario con ese email")
        current_app.logger.warning(f'El usuario {email} ya existe')
        return redirect(url_for('auth.register'))
    
    password = generate_password_hash(password=password, method = 'pbkdf2:sha512')

    new_user = user_datastore.create_user(name = name, email = email, password = password)

    db.session.commit()
    current_app.logger.info(f'Nuevo usuario creado - ID: {new_user.id}, Email: {email}')

    return redirect(url_for("auth.login"))  

@auth.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('main.index'))

