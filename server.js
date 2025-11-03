import express from 'express';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import dotenv from 'dotenv';
import * as userModel from './models/userModel.js';

dotenv.config();

const app = express();
app.use(express.json());

const pastaUploads = path.resolve('uploads');
if (!fs.existsSync(pastaUploads)) {
  fs.mkdirSync(pastaUploads);
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, pastaUploads);
  },
  filename: (req, file, cb) => {
    const nomeFinal = Date.now() + '-' + file.originalname;
    cb(null, nomeFinal);
  }
});
const upload = multer({ storage });

function verificarToken(req, res, next) {
  const authHeader = req.headers['authorization']; 
  const token = authHeader && authHeader.split(' ')[1]; 
  if (!token) {
    return res.status(401).json({ mensagem: 'Token não fornecido.' });
  }

  jwt.verify(token, process.env.JWT_SECRET || 'chave_secreta_fallback', (err, decoded) => {
    if (err) {
      return res.status(403).json({ mensagem: 'Token inválido ou expirado.' });
    }

    req.userId = decoded.userId; 
    next(); 
  });
}

app.post('/upload', verificarToken, upload.array('meusArquivos'), (req, res) => {
  console.log('Usuário fazendo upload:', req.userId); 

  console.log('Arquivos recebidos:', req.files);

  res.json({
    mensagem: 'Upload realizado com sucesso!',
    userId: req.userId,
    arquivos: req.files.map(file => ({
      nomeOriginal: file.originalname,
      nomeFinal: file.filename
    }))
  });
});

app.post('/register', async (req, res) => {
  try {
    const { username, email, password } = req.body;

    if (!username || !email || !password) {
      return res.status(400).json({ mensagem: 'username, email e password são obrigatórios.' });
    }

    const existe = userModel.findByUsername(username);
    if (existe) {
      return res.status(400).json({ mensagem: 'Nome de usuário já existe.' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const novo = userModel.addUser({ username, email, passwordHash });

    return res.status(201).json({ mensagem: 'Usuário criado com sucesso.', userId: novo.id });
  } catch (err) {
    console.error('Erro em /register', err);
    return res.status(500).json({ mensagem: 'Erro interno.' });
  }
});

app.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({ mensagem: 'username e password são obrigatórios.' });
    }

    const usuario = userModel.findByUsername(username);
    if (!usuario) {
      return res.status(401).json({ mensagem: 'Credenciais inválidas.' });
    }

    const senhaCorreta = await bcrypt.compare(password, usuario.passwordHash);
    if (!senhaCorreta) {
      return res.status(401).json({ mensagem: 'Credenciais inválidas.' });
    }

    const token = jwt.sign(
      { userId: usuario.id },
      process.env.JWT_SECRET || 'chave_secreta_fallback',
      { expiresIn: '1h' }
    );

    return res.status(200).json({
      mensagem: 'Login realizado com sucesso!',
      token
    });

  } catch (err) {
    console.error('Erro em /login', err);
    return res.status(500).json({ mensagem: 'Erro interno.' });
  }
});

app.get('/perfil', verificarToken, (req, res) => {
  const usuario = userModel.findById(req.userId);

  if (!usuario) {
    return res.status(404).json({ mensagem: 'Usuário não encontrado.' });
  }

  res.json({
    mensagem: 'Acesso autorizado.',
    user: {
      id: usuario.id,
      username: usuario.username,
      email: usuario.email
    }
  });
});

app.get('/', (req, res) => {
  res.send('🚀 Servidor rodando com autenticação JWT e upload protegido!');
});

app.listen(3000, () => {
  console.log('✅ Servidor rodando em http://localhost:3000');
});
