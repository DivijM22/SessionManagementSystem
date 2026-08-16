require('dotenv').config();
const mongoose=require('mongoose');
const express=require('express');
const cors=require('cors');
const cookieParser=require('cookie-parser');
const authRouter=require('./auth.routes');
const redisClient=require('./redis');

const app=express();
const port=process.env.PORT || 3000;

async function start(){
    try{
        app.listen(port,()=>console.log("App is listening on port",port));
        mongoose.connection.on('connected',()=>console.log("Connected to MongoDB"));
        mongoose.connection.on('disconnected',()=>console.log("Disconnected from MongoDB"));
        mongoose.connection.on('reconnected',()=>console.log("Reconnected to MongoDB"));
        mongoose.connection.on('error',err=>console.log("Mongoose connection error occurred:",err));
        await mongoose.connect(process.env.MONGO_URI);
        await redisClient.connect();
    }catch(err){
        if(err.code) console.log("Database error:",err);
        else console.log("Internal server error occurred:",err);
    }
}

app.use(express.json());
app.use(cors());
app.use(cookieParser());
app.use('/api/auth',authRouter);

app.use(function (err,req,res,next){
    if(err.custom)
    {
        const statusCode=err.statusCode || 500;
        const message=err.message || 'Something went wrong. Please try again.';
        return res.status(statusCode).json({
            success : false,
            message
        });
    }
    return res.status(500).json({
        success : false,
        message : 'Something went wrong. Please try again'
    });
});

start();