import express from "express";
import bodyParser from "body-parser";
import pg from "pg";
import 'dotenv/config';
import session from "express-session";
import passport from "passport";
import pgSession from "connect-pg-simple";
import { Strategy } from "passport-local";
import bcrypt from "bcrypt";
import { Strategy as GoogleStrategy } from "passport-google-oauth20";
//used for google auth user.findorcreate function implementation



const app = express();
const port = 3000;
const PostgresStore = pgSession(session);

const db = new pg.Pool({
    user: "postgres",
    host: "localhost",
    database: "secrets",
    password: process.env.db_password,
    port: 5432
});
app.use(express.static("public"));
app.use(bodyParser.urlencoded({extended: true}));
app.set("view engine", "ejs");
app.use(session({
    store: new PostgresStore({
        pool: db,
        createTableIfMissing: true
    }),
    secret: process.env.secret_key,
    resave: false,
    saveUninitialized: false,
    cookie: ({maxAge: 1000 * 60 * 60 * 24}) // 1 day cookie save
}));
app.use(passport.initialize());
app.use(passport.session());

passport.use(new Strategy({
    usernameField: "email",
    passwordField: "password"
}, async(email, password, cb)=>{
    try{
        console.log("email and password is:", email);
        const result =  await db.query("SELECT * FROM users WHERE email = $1",[email]);
        console.log("result is:", result.rows);
        if(result.rows.length > 0){
            const user = result.rows[0];
            const storedHashedPassword = user.password;
            const isMatch = await bcrypt.compare(password, storedHashedPassword);
            if(isMatch){
                return cb(null, user);
            }
            else{
                return cb(null,false);
            }
        }
        else{
             return cb(null, false);
        }
       
    }
    catch(err){
        return cb(err);

}
}));
passport.serializeUser((user,done)=>{
    done(null, user.email);
});

passport.deserializeUser(async(email,done)=>{
    try{
        const result = await db.query('SELECT * FROM users WHERE email = $1', [email]);
        if(result.rows.length > 0){
            console.log("found user");
            done(null, result.rows[0]);
        }
        else{
            done(null,false);
        }
    }
    catch(err){
        done(err);
    }

});



passport.use(
  new GoogleStrategy(
    {
      clientID: process.env.client_id,
      clientSecret: process.env.client_secret,
      callbackURL: "http://localhost:3000/auth/google/secrets",
    },
    async (accessToken, refreshToken, profile, cb) => {
         try {
        const email = profile.emails[0].value;
        const googleId = profile.id;
        const name = profile.displayName;

        // 1. Already linked Google account
        let result = await db.query(
          "SELECT * FROM users WHERE google_id = $1",
          [googleId]
        );

        if (result.rows.length > 0) {
          return cb(null, result.rows[0]);
        }

        // 2. Existing local user → link Google
        result = await db.query(
          "SELECT * FROM users WHERE email = $1",
          [email]
        );

        if (result.rows.length > 0) {
          const updated = await db.query(
            "UPDATE users SET google_id = $1, name = $2 WHERE email = $3 RETURNING *",
            [googleId, name, email]
          );
          return cb(null, updated.rows[0]);
        }

        // 3. New Google user
        const created = await db.query(
          `INSERT INTO users (email, google_id, name)
           VALUES ($1, $2, $3)
           RETURNING *`,
          [email, googleId, name]
        );

        return cb(null, created.rows[0]);
      } catch (err) {
        return cb(err);
      }
    }
  )
);


app.get("/", (req, res) => res.render("home.ejs"));
app.get("/auth/google",
  passport.authenticate("google", {
    scope: ["profile", "email"]
  })
);
app.get('/auth/google/secrets',
  passport.authenticate('google', { failureRedirect: '/login', failureMessage: true }),
  function(req, res) {
    res.redirect('/secrets');
  });

app.get("/register", (req, res) => res.render("register.ejs"));
app.get("/login", (req, res) => res.render("login.ejs"));
app.get("/secrets", (req,res)=>{
    if(req.isAuthenticated()){
        res.render("secrets.ejs");
    }
    else{
        res.redirect("/login");
    }
});

app.post("/register", async (req, res, next) => {
    const { email, password } = req.body;
    try {
        const checkResult = await db.query("SELECT * FROM users WHERE lower(email) = lower($1)", [email]);

        if (checkResult.rows.length > 0) {
            res.send("Email exists. Try logging in.");
        } else {
            const hash = await bcrypt.hash(password, 10);
            const result = await db.query(
                "INSERT INTO users (email, password) VALUES ($1, $2) RETURNING *",
                [email, hash]
            );
            const newUser = result.rows[0];

            req.login(newUser, (err) => {
                if (err) return next(err);
                res.redirect("/secrets");
            });
        }
    } catch (err) {
        next(err);
    }
});
app.post("/login", (req,res,next)=>{
    passport.authenticate("local",(err,user,info)=>{
        
        
        if(err){
            console.log("passport auth error:",err);
            return next(err);
        }
        if(!user){
            console.log("Auth failed info from passport:", info);
            return res.redirect("/login");
        }
        req.logIn(user,(err)=>{
            if(err){
                console.log("Login session erorr:", err);
                return next(err);
            }
                console.log("succesflly logged in");
                res.redirect("/secrets"); 
        });
    })(req,res,next);
});
app.get("/logout", (req,res,next)=>{
    req.logout((err)=>{
        if(err) return next(err);
        res.redirect("/");
    });
})

app.listen(port, () => console.log(`Server running on port ${port}`));