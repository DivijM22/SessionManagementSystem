const User=require('./user.model');
const mongoose=require('mongoose');
const crypto=require('crypto');
const bcrypt=require('bcrypt');
const {google}=require('googleapis');
const redisClient=require('./redis');

const oauth2Client=new google.auth.OAuth2(
    process.env.GMAIL_CLIENT_ID,
    process.env.GMAIL_CLIENT_SECRET
);

oauth2Client.setCredentials({
    refresh_token : process.env.GMAIL_REFRESH_TOKEN
});

const gmail=google.gmail({
    auth : oauth2Client,
    version : "v1"
});

const generateOtp=(otp_length)=>{
    otp_length=otp_length || 6;
    var otp="";
    for(var i=0;i<otp_length;i++) otp+=crypto.randomInt(0,10).toString();
    return otp;
}

async function sendEmail(to,subject,body){
    const message=[
        `To: ${to}`,
        `Subject : ${subject}`,
        `Content-Type: text/plain; charset=utf-8`,
        "",
        body
    ].join('\n');
    const encodedMessage=Buffer.from(message).toString('base64');
    const res=await gmail.users.messages.send({
        userId : "me",
        requestBody : {
            raw : encodedMessage
        }
    });
    return res.data;
}

const asyncHandler=function(fn){
    return function(req,res,next){
        Promise.resolve(fn(req,res,next)).catch(err=>{
            console.log(err);
            next(err);
        });
    }
}

const createError=(statusCode,message)=>{
    const error=new Error(message);
    error.statusCode=statusCode;
    error.custom=true;
    return error;
}

const validEmail=email=>/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(email);
const validUsername=username=>/^[a-zA-Z0-9][a-zA-Z0-9._-]{2,19}$/.test(username);

const hashPassword= async password=>{
    const salt=await bcrypt.genSalt(10);
    return bcrypt.hash(password,salt);
}

const signupUser=asyncHandler(async (req,res)=>{
    const {name,username,email,password}=req.body;
    if(!name || !username || !email || !password) throw createError(400,'Incomplete credentials');
    try{
        const hashedPassword=await hashPassword(password);
        const user=new User({name,username,email,password : hashedPassword});
        await user.save();
    }catch(err){
        if(err.code===11000) throw createError(409,'Username or email already exist');
        if(err instanceof mongoose.Error.ValidationError) throw createError(400,'Invalid username or email entered');
        throw err;
    }
    return res.status(201).json({
        success : true,
        message : 'Successfully created user. Log in to continue'
    });
});

const loginUser=asyncHandler(async (req,res)=>{
    const {identifier,password}=req.body;
    if(!identifier || !password) throw createError(400,'Incomplete credentials');
    var user=null,authenticated=false;
    if(validEmail(identifier)) user=await User.findOne({email : identifier, emailVerified : true});
    else if(validUsername(identifier)) user=await User.findOne({username : identifier, emailVerified : true});
    else throw createError(400,'Invalid identifier entered');
    if(user) authenticated=await user.matchPassword(password);
    if(!authenticated) throw createError(401,'Invalid username/email or password. Or User not verified.');
    const now=new Date();
    const session=await mongoose.startSession();
    var {deviceId}=req.cookies;
    const oldSession=req.cookies.sessionId;
    var hashedOldSession=null,oldUser=null;
    var setDeviceCookie=false;
    if(!deviceId){
        deviceId=crypto.randomUUID();
        setDeviceCookie=true;
    }
    const sessionId=crypto.randomBytes(32).toString('hex');
    const hashedSessionId=crypto.createHash('sha256').update(sessionId).digest('hex');
    try{
        await session.withTransaction(async function(){
            if(oldSession){
                hashedOldSession=crypto.createHash('sha256').update(oldSession).digest('hex');
                oldUser=await User.findOne({sessions : {
                    $elemMatch : {
                        sessionId : hashedOldSession
                    }
                }},null,{session});
            }
            await User.updateOne({_id : user._id},{
                $pull : {
                    sessions : {
                        $or : [{
                            expiresAt : {
                                $lte : now
                            }},{
                            absoluteExpiresAt : {
                                $lte : now
                            }
                        }]
                    }
                }
            },{session});
            const result=await User.updateOne({
                _id : user._id,
                sessions : {
                    $not : {
                        $elemMatch : {deviceId}
                    }
                },
                $expr : {
                    $lt : [{$size : '$sessions'},3]
                }
                },{
                    $push : {
                        sessions : {
                            sessionId : hashedSessionId,
                            deviceId,
                            expiresAt : new Date(now.getTime()+7*24*3600*1000),
                            absoluteExpiresAt : new Date(now.getTime()+30*24*3600*1000)
                        }
                    }
            },{session});
            if(result.matchedCount===0)
            {
                const checkUserSession=await User.exists({
                    _id : user._id,
                    sessions : {
                        $elemMatch : {
                            deviceId
                        }
                    }
                }).session(session);
            if(checkUserSession) throw createError(409,'User already logged into this device');
            throw createError(409,'Max device limit: 3 devices per user');
            }
            if(oldUser && !oldUser._id.equals(user._id)){
                await User.updateOne({_id : oldUser._id, sessions : {
                    $elemMatch : {
                        sessionId : hashedOldSession
                    }
                }},{
                    $pull : {
                        sessions : {
                            sessionId : hashedOldSession
                        }
                    }
                },{session});
            }
        });
    }catch(err){
        throw err;
    }finally{
        await session.endSession();
    }
    if(setDeviceCookie) res.cookie('deviceId',deviceId,{httpOnly : true, maxAge : 365*24*3600*1000});
    res.cookie('sessionId',sessionId,{httpOnly : true, maxAge : 7*24*3600*1000});
    return res.status(200).json({
        success : true,
        message : 'Successfully logged user in'
    });
});

const logoutUser=asyncHandler(async (req,res)=>{
    const {sessionId}=req.cookies;
    if(sessionId){
        const hashedSessionId=crypto.createHash('sha256').update(sessionId).digest('hex');
        await User.updateOne({"sessions.sessionId" : hashedSessionId},{
            $pull : {
                sessions : {
                    sessionId : hashedSessionId
                }
            }
        });
    }
    res.clearCookie('sessionId',{httpOnly : true});
    return res.status(200).json({
        success : true,
        message : 'Successfully logged user out.'
    });
});

const authMiddleware=asyncHandler(async (req,res,next)=>{
    const {sessionId}=req.cookies;
    if(!sessionId) throw createError(401,'Unauthorized access');
    const hashedSessionId=crypto.createHash('sha256').update(sessionId).digest('hex');
    const now=new Date();
    const result=await User.findOneAndUpdate({"sessions.sessionId" : hashedSessionId, sessions : {
        $elemMatch : {
            sessionId : hashedSessionId,
            absoluteExpiresAt : {$gt : now},
            expiresAt : {$gt : now}
    }}},{
        $set : {
            "sessions.$.expiresAt" : new Date(now.getTime()+7*24*3600*1000)
        }
    },{returnDocument : 'after'});
    if(!result) throw createError(401,'Expired or Invalid session.');
    req.auth={
        user : result,
        hashedSessionId
    }
    next();
});

const getUser=asyncHandler(async (req,res)=>{
    if(!req.auth) throw createError(401,'Unauthorized access');
    const {user}=req.auth;
    return res.status(200).json({
        success : true,
        message : 'Successfully fetched user information',
        data : {
            name : user.name,
            email : user.email,
            username : user.username
        }
    });
});

// controller for authenticated user to change password
const changePassword=asyncHandler(async (req,res)=>{
    if(!req.auth) throw createError(401,'User not authenticated. Log in again to continue');
    const {oldPassword,newPassword}=req.body;
    if(!oldPassword || !newPassword) throw createError(400,'Incomplete credentials');
    const userId=req.auth.user._id;
    const user=await User.findOne({_id : userId});
    if(!user) throw createError(404,'Requested resource group not found.')
    const checkPassword=await user.matchPassword(oldPassword);
    if(!checkPassword) throw createError(401,'Invalid password');
    const hashedPassword=await hashPassword(newPassword);
    const oldHashedPassword=user.password;
    const result=await User.updateOne({_id : userId, password : oldHashedPassword},{
        $set : {
            password : hashedPassword,
            sessions : []
        }
    });
    if(result.matchedCount===0) throw createError(409,'User password already modified');
    return res.status(200).json({
        success : true,
        message : 'Successfully changed user password'
    });
});

// controller for authenticated user to change username
const changeUsername=asyncHandler(async (req,res)=>{
    if(!req.auth) throw createError(401,'User not authenticated. Log in again to continue');
    const {newUsername,password}=req.body;
    if(!newUsername || !password) throw createError(400,'Incomplete credentials');
    const userId=req.auth.user._id;
    const user=await User.findOne({_id : userId});
    if(!user) throw createError(404,'Requested resource group not found.');
    const matchPassword=await user.matchPassword(password);
    if(!matchPassword) throw createError(401,'Incorrect password');
    try{
        const result=await User.updateOne({_id : userId, username : user.username},{$set : {username : newUsername}},{runValidators : true});
        if(result.matchedCount===0)
            throw createError(409,'Username already modified');
    }catch(err){
        if(err.code===11000) throw createError(409,'Username already exists');
        if(err instanceof mongoose.Error.ValidationError) throw createError(400,'Enter a valid username');
        throw err;
    }
    return res.status(200).json({
        success : true,
        message : 'Succesfully changed username'
    });
});

const requestOTP=asyncHandler(async (req,res)=>{
    const {email}=req.body;
    if(!email) throw createError(400,'Email not provided!');
    const checkEmail=await User.exists({email});
    if(!checkEmail) throw createError(401,'Invalid email');
    const generatedOtp=generateOtp(6);
    const hashedOtp=crypto.createHash('sha256').update(generatedOtp).digest('hex');
    const result=await redisClient.set(`user:${email}:otp`,hashedOtp,{
        EX : 300,
        NX : true
    });
    if(!result) throw createError(409,'Pls wait before requesting another otp');
    await sendEmail(email,'OTP Verification',`Your OTP for verification is: ${generatedOtp}. This OTP expires in 5 mins.`);
    return res.status(200).json({
        success : true,
        message : 'Successfully sent OTP'
    });
});

const verifyAndBurnOtpScript=`
    local storedOtp=redis.call("GET",KEYS[1])
    if not storedOtp then
        return -1
    end

    if storedOtp==ARGV[1] then
        redis.call("DEL",KEYS[1])
        return 1
    else
        return 0
    end
`

const verifyOTP=asyncHandler(async (req,res)=>{
    const {email,otp}=req.body;
    if(!email || !otp) throw createError(400,'Email or OTP not provided');
    const hashedOtp=crypto.createHash('sha256').update(otp).digest('hex');
    const result=await redisClient.eval(verifyAndBurnOtpScript,{
        keys : [`user:${email}:otp`],
        arguments : [hashedOtp]
    });
    if(result===-1 || result===0) throw createError(401,'Invalid or expired OTP');
    const updateRes=await User.updateOne({email, emailVerified : false},{
        $set : {
            emailVerified : true
        }
    });
    if(updateRes.matchedCount===0) throw createError(404,'User not found!');
    return res.status(200).json({
        success : true,
        message : 'Email verified successfully'
    });
});

const loginUserOTP=asyncHandler(async (req,res)=>{
    const {email,otp}=req.body;
    if(!email || !otp) throw createError(400,'Email or OTP not provided');
    if(!validEmail(email)) throw createError(400,'Invalid email address');
    const checkUser=await User.findOne({email, emailVerified : true});
    if(!checkUser) throw createError(401,'Invalid or unverified email.');
    const hashedOtp=crypto.createHash('sha256').update(otp).digest('hex');
    const result=await redisClient.eval(verifyAndBurnOtpScript,{
        keys : [`user:${email}:otp`],
        arguments : [hashedOtp]
    });
    console.log(result);
    if(result===-1 || result===0) throw createError(401,'Invalid or expired OTP');
    var {deviceId}=req.cookies;
    const oldSession=req.cookies.sessionId;
    var oldUser=null,hashedOldSession=null;
    var setDeviceCookie=false;
    if(!deviceId){
        deviceId=crypto.randomUUID();
        setDeviceCookie=true;
    }
    const sessionId=crypto.randomBytes(32).toString('hex');
    const hashedSessionId=crypto.createHash('sha256').update(sessionId).digest('hex');
    const now=new Date();
    const session=await mongoose.startSession();
    try{
        await session.withTransaction(async function(){
            if(oldSession){
                hashedOldSession=crypto.createHash('sha256').update(oldSession).digest('hex');
                oldUser=await User.findOne({sessions : {
                    $elemMatch : {
                        sessionId : hashedOldSession
                    }
                }}).session(session);
            }
            await User.updateOne({email},{
                $pull : {
                    sessions : {
                        $or : [{expiresAt : {$lte : now}},{absoluteExpiresAt : {$lte : now}}]
                    }
                }
            },{session});

            const updateResult=await User.updateOne({email,sessions : {
                $not : {
                    $elemMatch : {
                        deviceId
                    }
                }
                },
                    $expr : {
                        $lt : [{$size : '$sessions'},3]
                    }
                },{
                    $push : {
                        sessions : {
                            sessionId : hashedSessionId,
                            deviceId,
                            expiresAt : new Date(now.getTime()+7*24*3600*1000),
                            absoluteExpiresAt : new Date(now.getTime()+30*24*3600*1000)
                        }
                    }
            },{session});

            if(updateResult.matchedCount===0){
                const checkDuplicateSession=await User.exists({email, sessions : {
                    $elemMatch : {
                        deviceId
                    }
                }}).session(session);
                if(checkDuplicateSession) throw createError(409,'User already logged in');
                throw createError(409,'Max device limit: 3 devices');
            }

            if(oldUser && !oldUser._id.equals(checkUser._id)){
                await User.updateOne({_id : oldUser._id, sessions : {
                    $elemMatch : {
                        sessionId : hashedOldSession
                    }
                }},{
                    $pull : {
                        sessions : {
                            sessionId : hashedOldSession
                        }
                    }
                },{session});
            }
        });
    }catch(err){
        throw err;
    }finally{
        await session.endSession();
    }
    if(setDeviceCookie)
        res.cookie('deviceId',deviceId,{
            httpOnly : true,
            maxAge : 365*24*3600*1000
        });
    res.cookie('sessionId',sessionId,{
        httpOnly : true,
        maxAge : 7*24*3600*1000
    });
    return res.status(200).json({
        success : true,
        message : 'Succesfully logged user in'
    });
});

module.exports={signupUser,loginUser,logoutUser,authMiddleware,getUser,changePassword,changeUsername,loginUserOTP,requestOTP,verifyOTP};