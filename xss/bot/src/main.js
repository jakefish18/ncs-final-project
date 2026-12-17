const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const session = require('express-session');
const path = require('path');
const rateLimit = require("express-rate-limit");
const db = require('./dbInit');
const {botLogin, visitWithSession} = require("./bot")
const superagent = require("superagent");

const app = express();
const port = 3000;

app.set('view engine', 'ejs')
app.set('views', path.join(__dirname, 'views'));

const visitLimiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  max: 5,
  message: "Too many requests, please try again after a minute."
});

app.use(express.json());
app.use(express.static(__dirname));
app.use(express.static(path.join(__dirname, 'public')));
app.use(express.urlencoded({ extended: true }));


app.use(cors({
  origin: 'http://storage.app.local:8000',
  credentials: true
}));

app.use(session({
  secret: 'DSDMASDASMMDasjdjadjKDKJASJKdsjkjkdA',
  resave: false,
  saveUninitialized: true,
  cookie: { secure: false }
}));

app.get('/', (req, res) => {
  if(req.session.user){
    return res.redirect("/profile")
  }
  return res.render("index");
});

app.all('/register',(req,res)=>{
  if (req.method == "GET"){
    return res.render('register')
  }
  if (req.method == "POST"){
    const {username, password} = req.body;

    if (!username || !password) {
      return res.send('Username or pass is empty');
    }

    db.checkUser(username, (err,row)=>{
      if (err) {
        return res.send('Error check');
      }

      if (row) {
        return res.send('Username already exists');
      }

      db.addUser(username, password, 'null' ,(err) => {
        if (err) {
          return res.send('Error');
        }
        req.session.username = username;

        return res.redirect('/profile')
    })})
  }
})

app.all("/login",(req,res)=>{
  if (req.method == "GET"){
    return res.render("login")
  }
  if (req.method == "POST"){
    const {username, password} = req.body

    db.checkUser(username, (err, row) => {
      if (err) {
        return res.send('Error');
      }
      if (!row) {
        return res.send('Username or password incorrect');
      }

      if (row.password !== password) {
        return res.send('Username or password incorrect');
      }

      req.session.username = username;
      return res.redirect('/profile');
    });

  }
})

app.get('/profile',(req,res)=>{
  if (!req.session.username){
    return res.redirect('/register')
  }
  db.checkUser(req.session.username, (err, row) => {
    if (err) {
      return res.send('Error fetching user');
    }

    let imageUrl;
    if (row.image && row.image !== 'null') {
      imageUrl = "http://storage.app.local:8000/uploads/" + row.image;
    } else {
      imageUrl = "http://storage.app.local:8000/uploads/default.jpg";
    }

    res.render('profile', { username: req.session.username, imageUrl: imageUrl });
  })
})

app.get('/logout', (req, res) => {
  req.session.destroy((err) => {
    if (err) {
      return res.send('Error logging out');
    }
    res.redirect('/');
  });
});
app.all('/settings', (req, res) => {
  if (!req.session.username) {
    return res.send("Unauth");
  }

  if (req.method === "GET") {
    const user = req.session.username;
    db.checkUser(user, (err, row) => {
      if (err) {
        return res.send("Error retrieving user data");
      }
      res.render('settings', { username: row.username, image: row.image });
    });
    return;
  }

  if (req.method === "POST") {
    const {password, image } = req.body;

    const username = req.session.username

    if (!username || !password || !image) {
      return res.send("Fill all fields");
    }

    db.updateUser(username, password, image, (err) => {
      if (err) {
        return res.send("Error updating user");
      }
      return res.send("Settings updated successfully");
    });
  }
});
app.get("/admin",(req,res)=>{
  if(req.session.username != "admin"){
    return res.status(403).send("You haven't access")
  }

  return res.render("admin");
})
app.post("/admin", async (req, res) => {
  if(req.session.username != "admin"){
    return res.status(403).send("You haven't access")
  }

  let { url, method, body } = req.body;

  if (!method) {
    return res.status(400).send("Specify the method");
  }

  try {
    const response = await superagent[method.toLowerCase()](
      url
    )
      .set("Content-Type", "application/json")
      .send(body);

    res.render("admin", { response: response.body });
  } catch (error) {
    res.status(error.status || 500).send(`error: ${error.message}`);
  }
});


app.post('/visit',visitLimiter, async (req, res) => {
  const { message } = req.body;

  if (!message) {
    return res.send('URL is required');
  }
  try{
    const sessionCookieValue = await botLogin();

    if (!sessionCookieValue) {
      return res.status(500).send('Failed to get session cookie');
    }

    await visitWithSession(message, sessionCookieValue);

    res.status(200).send(`Bot visited: ${message}`);
  } catch (error) {
    console.error('Error in /visit:', error);
    res.status(500).send('Error processing request');
  } 
});

app.listen(port, () => {
  console.log(`Server is running on http://app.local:${port}`);
});
