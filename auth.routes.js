const express=require('express');
const {signupUser,loginUser,logoutUser,authMiddleware,getUser, changePassword, changeUsername, loginUserOTP, requestOTP, verifyOTP, changeEmail}=require('./auth.controller');

const router=express.Router();

router.post('/signup',signupUser);
router.post('/login',loginUser);
router.post('/logout',logoutUser);
router.get('/me',authMiddleware,getUser);
router.patch('/password',authMiddleware,changePassword)
router.patch('/username',authMiddleware,changeUsername);
router.post('/login/otp',loginUserOTP);
router.post('/otp/send',requestOTP);
router.post('/otp/verify',verifyOTP);

module.exports=router;