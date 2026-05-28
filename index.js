const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const UserModel = require("./models/UserModel");

const app = express();

app.use(express.json());

// MongoDB Connection
mongoose.connect("mongodb://127.0.0.1:27017/authDB")
.then(() => {
    console.log("MongoDB Connected ✅");
})
.catch((err) => {
    console.log(err);
});

// Home Route
app.get("/", (req, res) => {
    res.send("Authentication Server Running 🚀");
});

// REGISTER ROUTE
app.post("/register", async (req, res) => {

    try {

        // Hash Password
        const hashedPassword = await bcrypt.hash(req.body.password, 10);

        // Save User
        const user = await UserModel.create({

            name: req.body.name,
            email: req.body.email,
            password: hashedPassword

        });

        res.json({
            success: true,
            message: "User Registered Successfully",
            user: user
        });

    } catch (error) {

        res.json({
            success: false,
            message: error.message
        });

    }

});

app.post("/login", async (req, res) => {

    try {

        // Find user by email
        const user = await UserModel.findOne({
            email: req.body.email
        });

        // Check if user exists
        if (!user) {

            return res.json({
                success: false,
                message: "User not found"
            });

        }

        // Compare password
        const isPasswordCorrect = await bcrypt.compare(
            req.body.password,
            user.password
        );

        if (!isPasswordCorrect) {

            return res.json({
                success: false,
                message: "Invalid password"
            });

        }

        // Generate JWT Token
        const token = jwt.sign(

            {
                userId: user._id
            },

            "secretkey",

            {
                expiresIn: "1h"
            }

        );

        res.json({
            success: true,
            message: "Login Successful",
            token: token
        });

    } catch (error) {

        res.json({
            success: false,
            message: error.message
        });

    }

});
app.get("/profile", (req, res) => {

    try {

        // Get token from header
        const authHeader = req.headers.authorization;

        if (!authHeader) {

            return res.json({
                success: false,
                message: "No token provided"
            });

        }

        // Remove "Bearer " if present
        const token = authHeader.replace("Bearer ", "").trim();

        // Verify token
        const decoded = jwt.verify(token, "secretkey");

        res.json({
            success: true,
            message: "Protected route accessed",
            user: decoded
        });

    } catch (error) {

        res.json({
            success: false,
            message: error.message
        });

    }

});

// Start Server
app.listen(3000, () => {
    console.log("Server started on port 3000");
});